package deploy_test

import (
	"os"
	"strings"
	"testing"
)

func TestReleaseTargetKeepsArtifactsAtomic(t *testing.T) {
	data, err := os.ReadFile("../Makefile")
	if err != nil {
		t.Fatalf("read Makefile: %v", err)
	}
	makefile := string(data)
	start := strings.Index(makefile, "\nrelease:\n")
	if start < 0 {
		t.Fatal("release target not found")
	}
	target := makefile[start:]
	if next := strings.Index(target[1:], "\n\n"); next >= 0 {
		target = target[:next+1]
	}

	required := []string{
		`git status --porcelain`,
		`git commit -m "chore: 固定发版镜像 tag $(TAG)"`,
		`git tag "$(TAG)"`,
		`podman build --build-arg VERSION=$(TAG) -t $(RELEASE_IMAGE) .`,
		`podman push $(RELEASE_IMAGE)`,
		`ssh $(RELEASE_HOST) "kubectl apply -f -" < deploy/certloop.yaml`,
		`ssh $(RELEASE_HOST) "kubectl -n $(NAMESPACE) rollout status deployment/certloop"`,
		`kubectl -n $(NAMESPACE) rollout undo deployment/certloop`,
		`kubectl -n $(NAMESPACE) set image deployment/certloop certloop=$$PREVIOUS_IMAGE`,
		`未自动 push`,
	}
	for _, want := range required {
		if !strings.Contains(target, want) {
			t.Errorf("release target missing %q", want)
		}
	}

	order := []string{
		`git status --porcelain`,
		`git commit -m "chore: 固定发版镜像 tag $(TAG)"`,
		`git tag "$(TAG)"`,
		`podman build --build-arg VERSION=$(TAG) -t $(RELEASE_IMAGE) .`,
		`podman push $(RELEASE_IMAGE)`,
		`ssh $(RELEASE_HOST) "kubectl apply -f -" < deploy/certloop.yaml`,
	}
	previous := -1
	for _, marker := range order {
		index := strings.Index(target, marker)
		if index <= previous {
			t.Fatalf("release step %q is out of order", marker)
		}
		previous = index
	}
	if strings.Contains(target, "kubectl -n certloop set image deploy/certloop") {
		t.Error("release target must deploy the repository manifest instead of mutating live images")
	}
	// 回归守护：部署/回滚必须经 RELEASE_HOST 执行。本地 kubeconfig 不一定指向
	// 生产集群（2026-12-10 事故：裸 kubectl apply 误部署到 cluster-a.example.com 集群）。
	if strings.Contains(target, "\tkubectl apply") || strings.Contains(target, "\tkubectl -n $(NAMESPACE) rollout status") {
		t.Error("release target must deploy via ssh $(RELEASE_HOST), not the local kubectl context")
	}
	if strings.Contains(target, "git push") {
		t.Error("release target must not push git commits or tags automatically")
	}
}
