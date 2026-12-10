package deploy_test

import (
	"io"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type manifestObject struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name      string `yaml:"name"`
		Namespace string `yaml:"namespace"`
	} `yaml:"metadata"`
	Spec struct {
		Routes []struct {
			Match       string `yaml:"match"`
			Middlewares []struct {
				Name string `yaml:"name"`
			} `yaml:"middlewares"`
			Services []struct {
				Name string `yaml:"name"`
				Port int    `yaml:"port"`
			} `yaml:"services"`
		} `yaml:"routes"`
		TLS map[string]interface{} `yaml:"tls"`
	} `yaml:"spec"`
}

func TestGatewayManifest(t *testing.T) {
	objects := readManifest(t)

	var ingressRoute *manifestObject
	kinds := make(map[string]int)
	forbiddenMiddlewareName := "certloop-" + "forward" + "auth"
	for i := range objects {
		object := &objects[i]
		kinds[object.Kind]++
		if object.Metadata.Namespace == "onecloud" {
			t.Errorf("%s/%s must not modify onecloud namespace", object.Kind, object.Metadata.Name)
		}
		if object.Kind == "TLSStore" {
			t.Errorf("manifest must not define TLSStore")
		}
		if object.Kind == "Middleware" && object.Metadata.Name == forbiddenMiddlewareName {
			t.Errorf("forbidden Middleware %q must not be present", forbiddenMiddlewareName)
		}
		if object.Kind == "IngressRoute" && object.Metadata.Name == "certloop" {
			ingressRoute = object
		}
	}

	if kinds["ClusterRole"] != 1 || kinds["ClusterRoleBinding"] != 1 {
		t.Errorf("unexpected RBAC object counts: ClusterRole=%d ClusterRoleBinding=%d",
			kinds["ClusterRole"], kinds["ClusterRoleBinding"])
	}
	if kinds["Secret"] != 0 {
		t.Errorf("manifest must not embed a Secret object (credentials are created manually), got %d",
			kinds["Secret"])
	}
	if kinds["Middleware"] != 1 {
		t.Errorf("Middleware count = %d, want 1", kinds["Middleware"])
	}
	if ingressRoute == nil {
		t.Fatal("certloop IngressRoute not found")
	}
	assertRoutes(t, ingressRoute)
}

func TestOptionalOperationalTemplatesAreDocumented(t *testing.T) {
	data, err := os.ReadFile("certloop.yaml")
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	manifest := string(data)
	for _, want := range []string{
		"kind: PersistentVolumeClaim",
		"name: certloop-cache",
		"claimName: certloop-cache",
		`#   prometheus.io/scrape: "true"`,
		`#   prometheus.io/port: "80"`,
		`#   prometheus.io/path: "/metrics"`,
	} {
		if !strings.Contains(manifest, want) {
			t.Errorf("manifest missing optional operational template %q", want)
		}
	}
	// 缓存卷已切换为 PVC；不允许 emptyDir 与 PVC 双缓存卷并存。
	if strings.Contains(manifest, "emptyDir: {}") {
		t.Error("cache volume must use the PVC, not emptyDir (dual cache volumes forbidden)")
	}
	if regexp.MustCompile(`(?m)^\s+prometheus\.io/scrape:`).MatchString(manifest) {
		t.Error("Prometheus scrape annotation must remain disabled by default")
	}
}

func readManifest(t *testing.T) []manifestObject {
	t.Helper()
	file, err := os.Open("certloop.yaml")
	if err != nil {
		t.Fatalf("open manifest: %v", err)
	}
	defer file.Close()

	decoder := yaml.NewDecoder(file)
	var objects []manifestObject
	for {
		var object manifestObject
		err := decoder.Decode(&object)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("decode manifest: %v", err)
		}
		if object.Kind != "" {
			objects = append(objects, object)
		}
	}
	return objects
}

func assertRoutes(t *testing.T, ingressRoute *manifestObject) {
	t.Helper()
	wantMiddleware := map[string][]string{
		"/certloop/status":   {"certloop-strip"},
		"/certloop/health":   {"certloop-strip"},
		"/certloop/metrics":  {"certloop-strip"},
		"/certloop/ui":       {"certloop-strip"},
		"/certloop/renew":    {"certloop-strip"},
		"/certloop/probe":    {"certloop-strip"},
		"/certloop/discover": {"certloop-strip"},
		"/certloop/verify":   {"certloop-strip"},
	}
	if len(ingressRoute.Spec.Routes) != len(wantMiddleware) {
		t.Fatalf("IngressRoute routes = %d, want %d", len(ingressRoute.Spec.Routes), len(wantMiddleware))
	}
	if len(ingressRoute.Spec.TLS) != 0 {
		t.Errorf("IngressRoute tls = %v, want empty map", ingressRoute.Spec.TLS)
	}

	pathPattern := regexp.MustCompile("Path\\(`([^`]+)`\\)")
	hostPattern := regexp.MustCompile("Host\\(`([^`]+)`\\)")
	seen := make(map[string]bool)
	for _, route := range ingressRoute.Spec.Routes {
		if strings.Contains(route.Match, "PathPrefix(") {
			t.Errorf("route %q must not use PathPrefix", route.Match)
		}
		hosts := hostPattern.FindAllStringSubmatch(route.Match, -1)
		if len(hosts) != 1 || hosts[0][1] != "certops.example.com" {
			t.Errorf("route %q has unexpected Host expression", route.Match)
		}
		matches := pathPattern.FindAllStringSubmatch(route.Match, -1)
		if len(matches) != 1 {
			t.Errorf("route %q contains %d exact Path expressions, want 1", route.Match, len(matches))
			continue
		}
		path := matches[0][1]
		want, ok := wantMiddleware[path]
		if !ok {
			t.Errorf("unexpected gateway path %q", path)
			continue
		}
		if seen[path] {
			t.Errorf("duplicate gateway path %q", path)
		}
		seen[path] = true

		got := make([]string, 0, len(route.Middlewares))
		for _, middleware := range route.Middlewares {
			got = append(got, middleware.Name)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s middlewares = %v, want %v", path, got, want)
		}
		if len(route.Services) != 1 {
			t.Errorf("%s services = %d, want 1", path, len(route.Services))
			continue
		}
		if service := route.Services[0]; service.Name != "certloop" || service.Port != 80 {
			t.Errorf("%s service = %s:%d, want certloop:80", path, service.Name, service.Port)
		}
	}

	missing := make([]string, 0)
	for path := range wantMiddleware {
		if !seen[path] {
			missing = append(missing, path)
		}
	}
	sort.Strings(missing)
	if len(missing) != 0 {
		t.Errorf("missing exact gateway paths: %v", missing)
	}
}
