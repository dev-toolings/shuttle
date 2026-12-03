//go:build linux

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/bay"
)

const bayInfraRoot = "/run/shuttle-bay-infra"
const bayInfraTokenKey = "BAY_INFRA_RELAY_TOKEN"

type bayInfraRequest struct {
	Action    string   `json:"action"`
	Name      string   `json:"name"`
	Instance  string   `json:"instance"`
	Services  []string `json:"services,omitempty"`
	Seed      string   `json:"seed,omitempty"`
	Protected []string `json:"protected,omitempty"`
}

type bayInfraReply struct {
	Error      string `json:"error,omitempty"`
	Token      string `json:"token,omitempty"`
	DB         string `json:"db_password,omitempty"`
	Redis      string `json:"redis_password,omitempty"`
	Rabbit     string `json:"rabbit_password,omitempty"`
	RabbitUser string `json:"rabbit_user,omitempty"`
	Meili      string `json:"meili_key,omitempty"`
	Index      string `json:"meili_index,omitempty"`
}

var bayInfraCall = callBayInfrastructure

func callBayInfrastructure(ctx context.Context, req bayInfraRequest) (bayInfraReply, error) {
	var reply bayInfraReply
	path := filepath.Join(bayInfraRoot, "admin", "socket")
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return reply, errors.New("Bay infrastructure administrative socket is unavailable")
	}
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "unix", path)
	if err != nil {
		return reply, fmt.Errorf("connect to Bay infrastructure: %w", err)
	}
	defer conn.Close()
	deadline := time.Now().Add(90 * time.Second)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return reply, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return reply, fmt.Errorf("send Bay infrastructure %s request: %w", req.Action, err)
	}
	if err := json.NewDecoder(io.LimitReader(conn, 8192)).Decode(&reply); err != nil {
		return reply, fmt.Errorf("read Bay infrastructure %s response: %w", req.Action, err)
	}
	if reply.Error != "" {
		return reply, fmt.Errorf("Bay infrastructure %s: %s", req.Action, reply.Error)
	}
	return reply, nil
}

func (h bayHost) infrastructure(ctx context.Context, action string, r *bayRecord) (bayInfraReply, error) {
	req := bayInfraRequest{Action: action, Name: r.Identity.Database, Instance: r.Instance, Services: r.InfraServices}
	if action == "ensure" {
		if h.policy.Infrastructure.PostgreSQL {
			req.Seed, req.Protected = h.policy.Database.SeedSHA256, h.policy.Database.Protected
		}
	}
	return bayInfraCall(ctx, req)
}

func bayInfraBindings(i *bay.Infrastructure, name string, reply bayInfraReply) (map[string][]byte, []byte, error) {
	bindings := map[string][]byte{}
	var db []byte
	if !bayDigest.MatchString("sha256:" + reply.Token) {
		return nil, nil, errors.New("Bay infrastructure reply has no valid relay credential")
	}
	if i.PostgreSQL {
		if !bayDigest.MatchString("sha256:" + reply.DB) {
			return nil, nil, errors.New("Bay infrastructure reply has no valid database credential")
		}
		dsn := url.URL{Scheme: "postgresql", Host: "relay:5432", User: url.UserPassword(name, reply.DB), Path: "/" + name, RawQuery: "sslmode=disable"}
		db = []byte(dsn.String())
	}
	if i.RedisURL != "" {
		if !bayDigest.MatchString("sha256:" + reply.Redis) {
			return nil, nil, errors.New("Bay infrastructure reply has no valid Redis credential")
		}
		dsn := url.URL{Scheme: "redis", Host: "relay:6379", User: url.UserPassword("", reply.Redis)}
		bindings[i.RedisURL] = []byte(dsn.String())
	}
	if i.RabbitURL != "" {
		if !bayDigest.MatchString("sha256:"+reply.Rabbit) || reply.RabbitUser == "" {
			return nil, nil, errors.New("Bay infrastructure reply has no valid RabbitMQ credential")
		}
		dsn := url.URL{Scheme: "amqp", Host: "relay:5672", User: url.UserPassword(reply.RabbitUser, reply.Rabbit), Path: "/" + name}
		if i.RabbitQueue != "" {
			dsn.Path += "/" + i.RabbitQueue
		}
		bindings[i.RabbitURL] = []byte(dsn.String())
	}
	if i.SearchURL != "" {
		sum := sha256.Sum256([]byte(name))
		if reply.Meili == "" || reply.Index != fmt.Sprintf("sb_%x_listings", sum[:16]) {
			return nil, nil, errors.New("Bay infrastructure reply has no valid Meilisearch binding")
		}
		bindings[i.SearchURL] = []byte("http://relay:7700")
		bindings[i.SearchKey] = []byte(reply.Meili)
		bindings[i.SearchIndex] = []byte(reply.Index)
	}
	return bindings, db, nil
}
