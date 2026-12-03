//go:build linux

package cli

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/bay"
)

// Preview data services run inside the preview stack. One root-only secret
// per preview derives every service password, so a repeated up keeps the
// credentials that the running services already accepted.

// bayInfraUser is the account of the official Debian-based Redis and RabbitMQ
// images. Running as that account needs no capability inside the task.
const bayInfraUser = "999:999"

func (h bayHost) infraCredentialPath(r *bayRecord) string {
	return filepath.Join(h.root, r.Identity.Key+".infra")
}

func (h bayHost) infraCredential(r *bayRecord) ([]byte, error) {
	f := h.infraCredentialPath(r)
	b, e := os.ReadFile(f)
	if os.IsNotExist(e) {
		var raw [32]byte
		if _, e = rand.Read(raw[:]); e != nil {
			return nil, e
		}
		b = []byte(hex.EncodeToString(raw[:]))
		e = writeRootFile(f, b, 0600)
	}
	if e != nil {
		return nil, e
	}
	if !bayDigest.MatchString("sha256:" + string(b)) {
		return nil, errors.New("invalid Bay infrastructure credential")
	}
	return b, nil
}

func (h bayHost) dropInfraCredential(r *bayRecord) error {
	if e := os.Remove(h.infraCredentialPath(r)); e != nil && !os.IsNotExist(e) {
		return e
	}
	return syncRootRecoveryDir(h.root)
}

func bayInfraPassword(credential []byte, kind string) string {
	mac := hmac.New(sha256.New, credential)
	mac.Write([]byte(kind))
	return hex.EncodeToString(mac.Sum(nil))
}

// bayInfraBindings returns the application secrets that point at the
// preview's own data services on its private overlay.
func bayInfraBindings(i *bay.Infrastructure, credential []byte) map[string][]byte {
	bindings := map[string][]byte{}
	if i.RedisURL != "" {
		dsn := url.URL{Scheme: "redis", Host: "redis:6379", User: url.UserPassword("", bayInfraPassword(credential, "redis"))}
		bindings[i.RedisURL] = []byte(dsn.String())
	}
	if i.RabbitURL != "" {
		dsn := url.URL{Scheme: "amqp", Host: "rabbitmq:5672", User: url.UserPassword("bay", bayInfraPassword(credential, "rabbitmq")), Path: "/preview"}
		if i.RabbitQueue != "" {
			dsn.Path += "/" + i.RabbitQueue
		}
		bindings[i.RabbitURL] = []byte(dsn.String())
	}
	if i.SearchURL != "" {
		bindings[i.SearchURL] = []byte("http://meilisearch:7700")
		bindings[i.SearchKey] = []byte(bayInfraPassword(credential, "meilisearch"))
	}
	return bindings
}

// bayInfraConfig returns the configuration file of one data service. It holds
// the service password, so it is delivered as a Swarm secret.
func bayInfraConfig(kind string, credential []byte) (string, []byte) {
	pw := bayInfraPassword(credential, kind)
	switch kind {
	case "redis":
		return "redis.conf", fmt.Appendf(nil, "bind 0.0.0.0\nport 6379\nprotected-mode yes\nrequirepass %s\nmaxmemory 48mb\nmaxmemory-policy noeviction\nsave \"\"\nappendonly no\ndir /tmp\n", pw)
	case "rabbitmq":
		return "rabbitmq.conf", fmt.Appendf(nil, "default_user = bay\ndefault_pass = %s\ndefault_vhost = preview\nvm_memory_high_watermark.absolute = 200MiB\ndisk_free_limit.absolute = 16MiB\nlog.console = true\nlog.file = false\n", pw)
	default:
		return "meilisearch.toml", fmt.Appendf(nil, "env = \"production\"\nmaster_key = \"%s\"\nhttp_addr = \"0.0.0.0:7700\"\ndb_path = \"/meili_data/data.ms\"\ndump_dir = \"/meili_data/dumps\"\nsnapshot_dir = \"/meili_data/snapshots\"\nno_analytics = true\nmax_indexing_memory = \"256 MiB\"\nmax_indexing_threads = 1\n", pw)
	}
}

// bayInfraService renders one data service task. Compose interpolates `$`
// in the stack file, so a literal shell `$` is written `$$`. It never joins the edge
// network and its configuration arrives only through its secret.
func bayInfraService(kind, image, instance, secret string, labels map[string]string) (map[string]any, map[string]any) {
	s := bayService(image, bay.InfraCPU[kind], bay.InfraMemory[kind], instance)
	target, _ := bayInfraConfig(kind, nil)
	s["secrets"] = []map[string]any{{"source": secret, "target": target, "mode": 0444}}
	tmp := map[string]any{"type": "tmpfs", "target": "/tmp", "tmpfs": map[string]any{"size": 16 << 20}}
	volumes := map[string]any{}
	switch kind {
	case "redis":
		s["user"] = bayInfraUser
		s["command"] = []string{"redis-server", "/run/secrets/" + target}
		s["volumes"] = []any{tmp}
		s["healthcheck"] = bayInfraHealth("3s", "CMD-SHELL", `redis-cli --no-auth-warning -a "$$(sed -n 's/^requirepass //p' /run/secrets/redis.conf)" ping | grep -qx PONG`)
	case "rabbitmq":
		s["user"] = bayInfraUser
		s["environment"] = map[string]string{"RABBITMQ_CONFIG_FILE": "/run/secrets/" + target}
		s["volumes"] = []any{tmp, map[string]any{"type": "tmpfs", "target": "/var/lib/rabbitmq", "tmpfs": map[string]any{"size": 128 << 20}}}
		s["healthcheck"] = bayInfraHealth("20s", "CMD", "rabbitmq-diagnostics", "-q", "check_local_alarms")
	default:
		s["environment"] = map[string]string{"MEILI_CONFIG_FILE_PATH": "/run/secrets/" + target}
		volumes[kind+"_data"] = map[string]any{"driver": "local", "labels": labels}
		s["volumes"] = []any{tmp, map[string]any{"type": "volume", "source": kind + "_data", "target": "/meili_data"}}
		s["healthcheck"] = bayInfraHealth("3s", "CMD", "curl", "-fsS", "-o", "/dev/null", "http://127.0.0.1:7700/health")
	}
	return s, volumes
}

// bayInfraHealth leaves a slow first boot its start period: RabbitMQ's
// Erlang CLI alone takes several seconds under its CPU limit.
func bayInfraHealth(timeout string, test ...string) map[string]any {
	return map[string]any{"test": test, "interval": "5s", "timeout": timeout, "retries": 12, "start_period": "90s"}
}
