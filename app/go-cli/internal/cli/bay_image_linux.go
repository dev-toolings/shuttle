//go:build linux

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"time"
)

// OCI image VOLUME declarations can create anonymous host volumes even when
// the rendered Swarm stack has no mounts. Inspect the selected platform's
// authenticated config before allowing that image to start.
func readBayImageConfig(ctx context.Context, repo, digest string) (map[string]json.RawMessage, error) {
	client := http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	fetch := func(kind, d string) ([]byte, error) {
		if !bayDigest.MatchString(d) {
			return nil, errors.New("invalid OCI descriptor digest")
		}
		req, e := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1:5000/v2/"+strings.TrimPrefix(repo, "127.0.0.1:5000/")+"/"+kind+"/"+d, nil)
		if e != nil {
			return nil, e
		}
		req.Header.Set("Accept", "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json, application/octet-stream")
		res, e := client.Do(req)
		if e != nil {
			return nil, e
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return nil, fmt.Errorf("read Bay image %s: HTTP %d", kind, res.StatusCode)
		}
		b, e := io.ReadAll(io.LimitReader(res.Body, 4<<20+1))
		if e != nil {
			return nil, e
		}
		hash := sha256.Sum256(b)
		if len(b) > 4<<20 || "sha256:"+hex.EncodeToString(hash[:]) != d {
			return nil, errors.New("Bay OCI descriptor content mismatch")
		}
		return b, nil
	}
	type descriptor struct {
		Digest   string
		Platform struct{ OS, Architecture string }
	}
	for depth := 0; depth < 2; depth++ {
		b, e := fetch("manifests", digest)
		if e != nil {
			return nil, e
		}
		var man struct {
			Manifests []descriptor
			Config    descriptor
		}
		if e = json.Unmarshal(b, &man); e != nil {
			return nil, e
		}
		if man.Config.Digest != "" {
			b, e = fetch("blobs", man.Config.Digest)
			if e != nil {
				return nil, e
			}
			var data struct {
				OS, Architecture string
				Config           struct{ Volumes map[string]json.RawMessage }
			}
			if e = json.Unmarshal(b, &data); e != nil {
				return nil, e
			}
			if data.OS != "linux" || data.Architecture != runtime.GOARCH {
				return nil, errors.New("Bay image platform differs from target")
			}
			return data.Config.Volumes, nil
		}
		digest = ""
		for _, v := range man.Manifests {
			if v.Platform.OS == "linux" && v.Platform.Architecture == runtime.GOARCH {
				if digest != "" {
					return nil, errors.New("ambiguous platform in Bay image index")
				}
				digest = v.Digest
			}
		}
		if digest == "" {
			return nil, errors.New("Bay image lacks the target platform")
		}
	}
	return nil, errors.New("unsupported nested Bay image index")
}

var bayImageVolumes = readBayImageConfig

func bayVerifyMounts(volumes map[string]json.RawMessage, storage string, migration bool) error {
	for target := range volumes {
		if target != "/tmp" && (target != storage || migration) {
			return fmt.Errorf("image-declared volume %s has no owned mount for every Bay task", target)
		}
	}
	return nil
}
