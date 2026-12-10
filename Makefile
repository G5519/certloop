# certloop

.PHONY: build run check test clean lint podman-build podman-push release status renew grant preview help

BINARY       ?= certloop
IMAGE_NAME   ?= certloop
TAG          ?= $(shell git rev-parse --short HEAD)
IMAGE_TAG    ?= $(TAG)
IMAGE        ?= $(IMAGE_NAME):$(IMAGE_TAG)
REGISTRY     ?= ghcr.io/G5519
RELEASE_IMAGE ?= $(REGISTRY)/certloop:$(TAG)
RELEASE_HOST ?= deploy@your-server.example.com
CONFIG_FILE  ?= ./config.yaml
NAMESPACE    ?= certloop
DOMAIN       ?=
SECRET       ?=
PORT         ?= 8099

build:
	go build -trimpath -ldflags="-s -w -buildid= -X main.version=$(TAG)" -o $(BINARY) ./cmd/certloop/

run: build
	CONFIG_FILE=$(CONFIG_FILE) ./$(BINARY)

check:
	go vet ./...

test:
	go test -race -count=1 ./...

clean:
	rm -f $(BINARY)

lint:
	@command -v staticcheck >/dev/null 2>&1 || { echo "请先安装 staticcheck"; exit 1; }
	staticcheck ./...

podman-build:
	podman build -t $(IMAGE) .

podman-push: podman-build
	@test -n "$(REGISTRY)" || { echo "请设置 REGISTRY，例如 REGISTRY=ghcr.io/G5519"; exit 1; }
	podman push $(IMAGE) $(REGISTRY)/$(IMAGE)

release:
	@set -eu; \
	PREVIOUS_IMAGE=""; \
	cleanup() { \
		status=$$?; \
		if [ $$status -ne 0 ]; then \
			echo "发布失败。回滚命令：" >&2; \
			echo "  ssh $(RELEASE_HOST) \"kubectl -n $(NAMESPACE) rollout undo deployment/certloop\"" >&2; \
			echo "  ssh $(RELEASE_HOST) \"kubectl -n $(NAMESPACE) set image deployment/certloop certloop=$$PREVIOUS_IMAGE\"" >&2; \
		fi; \
		exit $$status; \
	}; \
	trap cleanup EXIT HUP INT TERM; \
	printf '%s\n' "$(TAG)" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$$' || { \
		echo "TAG 必须使用 vX.Y.Z 语义版本号，禁止 latest 或短 SHA"; exit 1; \
	}; \
	test -z "$$(git status --porcelain)" || { \
		echo "发布前工作树必须干净，请先提交或清理本地改动"; exit 1; \
	}; \
	PREVIOUS_IMAGE=$$(sed -n -E 's#^[[:space:]]*image:[[:space:]]*##p' deploy/certloop.yaml | head -n 1); \
	test -n "$$PREVIOUS_IMAGE" || { echo "无法从 deploy/certloop.yaml 读取当前镜像"; exit 1; }; \
	CURRENT_IMAGE=$$(sed -n -E 's#^[[:space:]]*image:[[:space:]]*##p' deploy/certloop.yaml | head -n 1); \
	if [ "$$CURRENT_IMAGE" != "$(RELEASE_IMAGE)" ]; then \
		sed -i -E 's#^([[:space:]]*image:[[:space:]]*).*/certloop:[^[:space:]]*$$#\1$(RELEASE_IMAGE)#' deploy/certloop.yaml; \
		CURRENT_IMAGE=$$(sed -n -E 's#^[[:space:]]*image:[[:space:]]*##p' deploy/certloop.yaml | head -n 1); \
		test "$$CURRENT_IMAGE" = "$(RELEASE_IMAGE)" || { echo "清单镜像更新失败"; exit 1; }; \
		git add deploy/certloop.yaml; \
		git commit -m "chore: 固定发版镜像 tag $(TAG)" \
			-m "发布流程自动将部署清单固定到 $(RELEASE_IMAGE)。"; \
	fi; \
	FINAL_IMAGE=$$(sed -n -E 's#^[[:space:]]*image:[[:space:]]*##p' deploy/certloop.yaml | head -n 1); \
	test "$$FINAL_IMAGE" = "$(RELEASE_IMAGE)" || { echo "清单镜像必须指向 $(RELEASE_IMAGE)"; exit 1; }; \
	if git rev-parse -q --verify "refs/tags/$(TAG)" >/dev/null; then \
		test "$$(git rev-list -n 1 "$(TAG)")" = "$$(git rev-parse HEAD)" || { \
			echo "tag $(TAG) 已存在且不指向当前 HEAD；请更换版本号"; exit 1; \
		}; \
	else \
		git tag "$(TAG)"; \
	fi; \
	podman build --build-arg VERSION=$(TAG) -t $(RELEASE_IMAGE) .; \
	podman push $(RELEASE_IMAGE); \
	ssh $(RELEASE_HOST) "kubectl apply -f -" < deploy/certloop.yaml; \
	ssh $(RELEASE_HOST) "kubectl -n $(NAMESPACE) rollout status deployment/certloop"; \
	echo "发布完成：镜像、清单和 git tag 均为 $(TAG)"; \
	echo "提醒：本地提交和 tag 未自动 push，请按团队流程人工推送。"

status:
	kubectl get pods -n $(NAMESPACE) -l app.kubernetes.io/name=certloop -o wide
	kubectl logs -n $(NAMESPACE) deployment/certloop --tail=50

# 用法: make renew [DOMAIN=console.example.com]
renew:
	@POD=$$(kubectl get pod -n $(NAMESPACE) -l app.kubernetes.io/name=certloop \
		-o jsonpath='{.items[0].metadata.name}'); \
	kubectl port-forward -n $(NAMESPACE) $$POD 18080:8080 >/dev/null 2>&1 & \
	PF_PID=$$!; \
	trap 'kill $$PF_PID 2>/dev/null' EXIT; \
	sleep 2; \
	curl -fsS -X POST \
		"http://127.0.0.1:18080/renew$(if $(DOMAIN),?domain=$(DOMAIN),)"; \
	echo

# 用法: make grant SECRET=<namespace>/<secret-name>
# 风险: 立即更新集群的 ClusterRole certloop-target Secret 白名单。
grant:
	@test -n "$(SECRET)" || { echo "用法: make grant SECRET=<namespace>/<secret-name>"; exit 1; }
	@case "$(SECRET)" in */*) ;; *) echo "SECRET 必须使用 <namespace>/<secret-name>"; exit 1;; esac
	@SECRET_NS=$${SECRET%%/*}; \
	SECRET_NAME=$${SECRET#*/}; \
	test -n "$$SECRET_NS" && test -n "$$SECRET_NAME" && test "$${SECRET_NAME#*/}" = "$$SECRET_NAME" || { \
		echo "SECRET 必须使用 <namespace>/<secret-name>"; exit 1; \
	}; \
	command -v kubectl >/dev/null 2>&1 || { echo "未找到 kubectl"; exit 1; }; \
	command -v jq >/dev/null 2>&1 || { echo "未找到 jq"; exit 1; }; \
	TMP=$$(mktemp) || exit 1; \
	PATCHED=$$(mktemp) || exit 1; \
	trap 'rm -f "$$TMP" "$$PATCHED"' EXIT; \
	kubectl get clusterrole certloop-target -o json > "$$TMP" || exit 1; \
	if jq -e --arg name "$$SECRET_NAME" \
		'[.rules[] | select((.resources // []) | index("secrets")) | .resourceNames[]?] | index($$name) != null' \
		"$$TMP" >/dev/null; then \
		echo "Secret $$SECRET_NAME 已在 certloop-target 白名单中，跳过"; \
		exit 0; \
	fi; \
	jq --arg name "$$SECRET_NAME" \
		'.rules |= map(if ((.resources // []) | index("secrets")) != null then .resourceNames = (((.resourceNames // []) + [$$name]) | unique) else . end)' \
		"$$TMP" > "$$PATCHED" || exit 1; \
	echo "将仅向 ClusterRole certloop-target 的 Secret resourceNames 追加 $$SECRET_NAME"; \
	kubectl apply -f "$$PATCHED"

preview:
	@echo "预览地址: http://localhost:$(PORT)/dashboard.html?preview=1"
	python3 -m http.server $(PORT) --directory internal/server

help:
	@echo "make build          编译 certloop"
	@echo "make run            本地运行 (CONFIG_FILE=./config.yaml)"
	@echo "make check          go vet"
	@echo "make test           go test -race"
	@echo "make podman-build   使用 podman 构建 $(IMAGE)"
	@echo "make podman-push    推送到 REGISTRY (默认 $(REGISTRY))"
	@echo "make release        构建、推送并按 git sha 更新部署 (TAG=$(TAG))"
	@echo "make status         查看 Pod 和日志"
	@echo "make renew          手动触发 (可指定 DOMAIN=...)"
	@echo "make grant          追加 Secret 白名单并 apply"
	@echo "                    用法: SECRET=<namespace>/<secret-name>"
	@echo "                    风险: 立即修改集群 RBAC，仅执行最小 Secret 授权"
	@echo "make preview        本地预览 8 个动效场景 (PORT=$(PORT))"
