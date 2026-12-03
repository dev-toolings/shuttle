package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/dev-toolings/shuttle/app/go-cli/internal/bay"
)

func TestBayBuildKeepsImageTagAndRegistryCacheSeparate(t *testing.T) {
	for _, component := range []string{"api", "web"} {
		repo := bay.ImageRepository("demo", component)
		tag := repo + ":" + strings.Repeat("a", 64)
		work := bayWork{Builder: "preview-build", Dockerfile: "Dockerfile", Tag: tag}
		args, err := work.buildArgs("result.json")
		if err != nil {
			t.Fatal(err)
		}
		for flag, value := range map[string]string{
			"--tag":           tag,
			"--metadata-file": "result.json",
			"--cache-from":    "type=registry,ref=" + repo + ":buildcache",
			"--cache-to":      "type=registry,ref=" + repo + ":buildcache,mode=min,image-manifest=true,oci-mediatypes=true",
		} {
			i := slices.Index(args, flag)
			if i == -1 || i+1 == len(args) || args[i+1] != value {
				t.Fatalf("want %s %s, got %v", flag, value, args)
			}
		}
		if !slices.Contains(args, "--push") || args[len(args)-1] != "-" {
			t.Fatalf("build must push the image using the streamed context: %v", args)
		}
	}
	for _, invalid := range []string{
		"external.example/bay/demo/web:" + strings.Repeat("a", 64),
		"127.0.0.1:5000/demo-web:" + strings.Repeat("a", 64),
		bay.ImageRepository("demo", "api") + ":latest",
	} {
		if _, err := (bayWork{Tag: invalid}).buildArgs("result.json"); err == nil {
			t.Fatalf("accepted unscoped image tag %q", invalid)
		}
	}
}
