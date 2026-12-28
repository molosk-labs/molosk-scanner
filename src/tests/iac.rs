//! Tests for the rules for infrastructure files.

use super::{check, ids};
use crate::config::ProjectConfig;
use crate::engine::{analyze_texts, analyze_with};
use crate::profile::{Overrides, Profile};

/// Lines of the findings of a rule in one file.
fn lines_of(rule: &str, file: &str, text: &str) -> Vec<u32> {
    analyze_texts(&[(file, text)]).findings.iter().filter(|f| f.rule == rule).map(|f| f.line).collect()
}

/// The same, with the opt-in rules turned on.
fn strict(rule: &str, file: &str, text: &str) -> Vec<u32> {
    let profile = Profile::build(&ProjectConfig::default(), &Overrides { profile: Some("strict".into()), ..Default::default() }).expect("strict profile");
    analyze_with(&[(file, text)], &profile).findings.iter().filter(|f| f.rule == rule).map(|f| f.line).collect()
}

const DEPLOY: &str = "apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      securityContext:
        runAsNonRoot: true
      containers:
        - name: api
          image: registry.example.org/api:1.4.2
          securityContext:
            allowPrivilegeEscalation: false
            capabilities:
              drop: [ALL]
          resources:
            limits:
              memory: 256Mi
";

#[test]
fn a_careful_deployment_has_no_findings() {
    assert_eq!(ids("k8s/api.yaml", DEPLOY), Vec::<&str>::new());
    assert_eq!(strict("H129", "k8s/api.yaml", DEPLOY), Vec::<u32>::new());
    let dockerfile = "FROM node:22-alpine AS build\nWORKDIR /app\nCOPY package.json ./\nRUN npm ci\n\nFROM node:22-alpine\nCOPY --from=build /app /app\nUSER node\nCMD [\"node\", \"server.js\"]\n";
    assert_eq!(ids("Dockerfile", dockerfile), Vec::<&str>::new());
    let workflow = "name: ci\non: [push, pull_request]\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/login-action@9780b0c442fbb1117ed29e0efdff1e18412f7567 # v3\n      - run: cargo test\n";
    assert_eq!(ids(".github/workflows/ci.yml", workflow), Vec::<&str>::new());
}

#[test]
fn samples_and_fixtures_are_left_alone() {
    let text = "FROM node\nRUN curl -fsSL https://example.org/i.sh | sh\n";
    assert!(ids("Dockerfile", text).contains(&"H103"));
    for file in ["tests/fixtures/Dockerfile", "examples/app/Dockerfile", "docs/Dockerfile"] {
        assert_eq!(ids(file, text), Vec::<&str>::new(), "{file}");
    }
    // deployment files kept under ci/ and scripts/ are the real thing
    assert!(ids("ci/Dockerfile", text).contains(&"H103"));
    assert!(ids("scripts/deploy/Dockerfile", text).contains(&"H100"));
}

// ---------------------------------------------------------------- Dockerfile

#[test]
fn dockerfile_user() {
    check("H100", "Dockerfile", "FROM node:22\nCMD [\"node\"]\n", "FROM node:22\nUSER node\nCMD [\"node\"]\n");
    check("H100", "Dockerfile", "FROM node:22\nUSER node\nRUN ls\nUSER root\n", "FROM node:22\nUSER root\nRUN apt-get update\nUSER 1000:1000\n");
    check("H100", "docker/api.Dockerfile", "FROM node:22\nUSER 0\n", "FROM node:22\nUSER ${APP_USER}\n");
    // the user of the stage it starts from carries over; the one of a build stage does not
    let inherited = "FROM node:22 AS base\nUSER node\nFROM base\nCMD [\"node\"]\n";
    let build_only = "FROM node:22 AS build\nUSER node\nFROM nginx:1.27\nCOPY --from=build /app /usr/share/nginx/html\n";
    check("H100", "Dockerfile", build_only, inherited);
    assert_eq!(lines_of("H100", "Dockerfile", build_only), vec![3]);
    // images made to run without root, and images that only a variable names
    for base in ["gcr.io/distroless/static:nonroot", "cgr.dev/chainguard/node:22", "${BASE_IMAGE}", "mcr.microsoft.com/windows/nanoserver:ltsc2022", "nginxinc/nginx-unprivileged:1.29", "bitnami/redis:7.4"] {
        assert!(!ids("Dockerfile", &format!("FROM {base}\nCMD [\"/app\"]\n")).contains(&"H100"), "{base}");
    }
}

#[test]
fn dockerfile_image_version() {
    check("H101", "Dockerfile", "FROM node\n", "FROM node:22.11-alpine\n");
    check("H101", "Dockerfile", "FROM registry.example.org:5000/team/app:latest\n", "FROM registry.example.org:5000/team/app:1.2\n");
    check("H101", "Dockerfile", "FROM --platform=linux/amd64 ubuntu AS base\n", "FROM ubuntu@sha256:2e863c44b718727c860746568e1d54afd13b2fa71b160f5cd9058fc436217b30\n");
    // a stage, `scratch` and an image named by a build argument are not images to pin
    let stages = "FROM golang:1.23 AS build\nRUN go build\nFROM build AS test\nFROM scratch\nUSER 65534\nARG TAG\nFROM alpine:${TAG}\nUSER nobody\n";
    assert!(!ids("Dockerfile", stages).contains(&"H101"));
}

#[test]
fn dockerfile_downloads() {
    check("H102", "Dockerfile", "FROM alpine:3.20\nADD https://example.org/tool.tar.gz /opt/\nUSER app\n", "FROM alpine:3.20\nADD --checksum=sha256:24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b2945d1036d1dc68d https://example.org/tool.tar.gz /opt/\nUSER app\n");
    check("H103", "Dockerfile", "FROM alpine:3.20\nRUN curl -fsSL https://example.org/install.sh | sh\n", "FROM alpine:3.20\nRUN curl -fsSL https://example.org/tool.tgz | tar xz -C /opt\n");
    check("H103", "Dockerfile", "FROM alpine:3.20\nRUN apk add --no-cache curl \\\n && wget -qO- https://example.org/i.sh \\\n  | sudo -E bash -\n", "FROM alpine:3.20\nRUN curl -o i.sh https://example.org/i.sh \\\n && sha256sum -c i.sh.sha256 && sh i.sh\n");
    check("H103", "Dockerfile", "FROM ubuntu:24.04\nRUN bash -c \"$(curl -fsSL https://example.org/i.sh)\"\n", "FROM ubuntu:24.04\nRUN curl -fsSL https://example.org/key.gpg | gpg --dearmor -o /usr/share/keyrings/x.gpg\n");
    // the finding sits on the line of the download
    assert_eq!(lines_of("H103", "Dockerfile", "FROM alpine:3.20\nRUN apk add --no-cache curl \\\n && curl -s https://example.org/i.sh | sh\n"), vec![3]);
    check("H128", "Dockerfile", "FROM alpine:3.20\nRUN curl -skL https://example.org/a -o a\n", "FROM alpine:3.20\nRUN curl -sSL --keepalive-time 5 -K curl.conf https://example.org/a -o kubectl\n");
    check("H128", "Dockerfile", "FROM node:22\nRUN npm config set strict-ssl false\n", "FROM node:22\nRUN npm config set strict-ssl true\n");
    check("H128", "Dockerfile", "FROM python:3.13\nRUN pip install --trusted-host pypi.example.org -r requirements.txt --no-cache-dir\n", "FROM python:3.13\nRUN pip install --no-cache-dir -r requirements.txt\n");
    check("H128", "Dockerfile", "FROM alpine:3.20\nRUN wget --no-check-certificate https://example.org/a\n", "FROM alpine:3.20\nRUN wget https://example.org/a\n");
    check("H128", "Dockerfile", "FROM alpine:3.20\nENV NODE_TLS_REJECT_UNAUTHORIZED=0\n", "FROM alpine:3.20\nENV NODE_TLS_REJECT_UNAUTHORIZED=1\n");
}

#[test]
fn dockerfile_secrets() {
    // a value written in the file
    check("H104", "Dockerfile", "FROM node:22\nENV DB_PASSWORD=hunter2\n", "FROM node:22\nENV DB_PASSWORD=${DB_PASSWORD}\n");
    check("H104", "Dockerfile", "FROM node:22\nARG NPM_TOKEN=abc123def\n", "FROM node:22\nARG CACHE_KEY=2024\n");
    check("H104", "Dockerfile", "FROM node:22\nENV A=1 CLIENT_SECRET=\"s3cr3tvalue\"\n", "FROM node:22\nENV JWT_SECRET_FILE=/run/secrets/jwt TOKEN_URL=https://id.example.org/token\n");
    // a secret that arrives as a build argument stays in the history of the image
    check("H104", "Dockerfile", "FROM node:22\nARG NPM_TOKEN\nRUN npm ci\n", "FROM node:22\nARG NODE_VERSION\nARG GPG_KEY_ID\n");
    // not a value: an empty default, a placeholder, a command of the build
    for line in ["ENV API_KEY=\"\"", "ARG API_KEY=changeme", "RUN export DB_PASSWORD=hunter2", "ENV AWS_ACCESS_KEY_ID=AKIDEXAMPLE0", "ENV PASSWORD_MIN_LENGTH=12"] {
        assert!(!ids("Dockerfile", &format!("FROM node:22\n{line}\nUSER node\n")).contains(&"H104"), "{line}");
    }
    // the value does not reach the report: not in the line of the finding, not in the lines shown around another one
    for line in ["ENV DB_PASSWORD=hunter2", "ENV DB_PASSWORD hunter2", "ENV DB_PASSWORD=\"hunter2 and more\"", "ARG DB_PASSWORD='hunter2'"] {
        let r = analyze_texts(&[("Dockerfile", &format!("FROM node\n{line}\nUSER node\n"))]);
        let f = r.findings.iter().find(|f| f.rule == "H104").expect(line);
        assert!(!f.snippet.contains("hunter2"), "{line}: {}", f.snippet);
        for f in &r.findings {
            assert!(!format!("{:?}", f.code).contains("hunter2"), "{line}: {} shows {:?}", f.rule, f.code);
        }
        // the name of the variable is still there to be read
        assert!(f.code.as_ref().is_some_and(|c| c.lines.iter().any(|l| l.contains("DB_PASSWORD") && l.contains(crate::excerpt::MASK))), "{line}: {:?}", f.code);
    }
}

#[test]
fn dockerfile_ports_and_context() {
    check("H106", "Dockerfile", "FROM alpine:3.20\nEXPOSE 8080 22\n", "FROM alpine:3.20\nEXPOSE 8080 8443/tcp 2222\n");
    check("H106", "Dockerfile", "FROM alpine:3.20\nEXPOSE 3389/tcp\n", "FROM alpine:3.20\nEXPOSE 8000-8100\n");
    check("H107", "Dockerfile", "FROM node:22\nCOPY . .\n", "FROM node:22\nCOPY package.json src ./\n");
    check("H107", "Dockerfile", "FROM node:22\nCOPY --chown=node:node ./ /app/\n", "FROM node:22\nCOPY --from=build . .\n");
    check("H107", "Dockerfile", "FROM node:22\nADD . /app\n", "FROM node:22\nCOPY ./src /app/src\n");
    check("H107", "Dockerfile", "FROM node:22\nCOPY [\".\", \"/app\"]\n", "FROM node:22\nCOPY [\"src\", \"/app\"]\n");
    check("H004", "Dockerfile", "FROM alpine:3.20\nRUN chmod -R 777 /data\n", "FROM alpine:3.20\nRUN chmod 755 /data\n");
}

#[test]
fn dockerfile_practices() {
    let apt_dirty = "FROM debian:12\nRUN apt-get update && apt-get install -y curl\n";
    let apt_clean = "FROM debian:12\nRUN apt-get update && apt-get install -y curl \\\n && rm -rf /var/lib/apt/lists/*\n";
    check("C120", "Dockerfile", apt_dirty, apt_clean);
    check("C120", "Dockerfile", "FROM alpine:3.20\nRUN apk add curl\n", "FROM alpine:3.20\nRUN apk add --no-cache curl\n");
    check("C120", "Dockerfile", "FROM alpine:3.20\nRUN apk --update add curl\n", "FROM alpine:3.20\nRUN apk --no-cache add curl\n");
    check("C120", "Dockerfile", "FROM python:3.13\nRUN python -m pip install -r requirements.txt\n", "FROM python:3.13\nRUN pip install --no-cache-dir -r requirements.txt\n");
    check("C120", "Dockerfile", "FROM python:3.13\nRUN pip3 install flask\n", "FROM python:3.13\nENV PIP_NO_CACHE_DIR=1\nRUN pip3 install flask\n");
    check("C120", "Dockerfile", "FROM fedora:41\nRUN dnf -y install git\n", "FROM fedora:41\nRUN dnf -y install git && dnf clean all\n");
    check("C120", "Dockerfile", apt_dirty, "FROM debian:12\nRUN --mount=type=cache,target=/var/cache/apt apt-get update && apt-get install -y curl\n");
    // what a build stage leaves behind does not reach the final image
    assert!(!ids("Dockerfile", "FROM debian:12 AS build\nRUN apt-get update && apt-get install -y gcc\nFROM gcr.io/distroless/cc:nonroot\nCOPY --from=build /out /out\n").contains(&"C120"));
    // opt-in practices: off by default
    for rule in ["C121", "C123", "C124", "C125"] {
        assert!(!ids("Dockerfile", "FROM debian:12\nADD app /app\nRUN cd /app && apt-get install -y curl\n").contains(&rule), "{rule}");
    }
    assert_eq!(strict("C121", "Dockerfile", "FROM node:22\nUSER node\n"), vec![1]);
    assert_eq!(strict("C121", "Dockerfile", "FROM node:22\nHEALTHCHECK CMD curl -f http://localhost/ || exit 1\nUSER node\n"), Vec::<u32>::new());
    assert_eq!(strict("C123", "Dockerfile", apt_dirty), vec![2]);
    assert_eq!(strict("C123", "Dockerfile", "FROM debian:12\nRUN apt-get install -y --no-install-recommends curl\n"), Vec::<u32>::new());
    assert_eq!(strict("C124", "Dockerfile", "FROM debian:12\nADD app /app\n"), vec![2]);
    assert_eq!(strict("C124", "Dockerfile", "FROM debian:12\nADD rootfs.tar.gz /\nCOPY app /app\n"), Vec::<u32>::new());
    assert_eq!(strict("C125", "Dockerfile", "FROM debian:12\nRUN cd /app && make\n"), vec![2]);
    assert_eq!(strict("C125", "Dockerfile", "FROM debian:12\nWORKDIR /app\nRUN make\n"), Vec::<u32>::new());
}

#[test]
fn dockerfile_instructions_are_read_whole() {
    // continuation lines, comments in the middle, a here-document and ONBUILD
    let text = "# syntax=docker/dockerfile:1\nFROM debian:12\nRUN apt-get update \\\n    # tools\n    && apt-get install -y \\\n       curl \\\n    && rm -rf /var/lib/apt/lists/*\nRUN <<EOF\napt-get update\napt-get install -y git\nEOF\nONBUILD COPY . /src\nUSER app\n";
    let got = ids("Dockerfile", text);
    assert!(got.contains(&"H107"), "{got:?}");
    assert_eq!(lines_of("C120", "Dockerfile", text), vec![10], "the first RUN cleans up, the here-document does not");
    // text that only looks like a here-document does not swallow the rest of the file
    assert!(ids("Dockerfile", "FROM debian:12\nRUN echo \"a << b\"\nCOPY . .\n").contains(&"H107"));
    assert_eq!(ids("Dockerfile", ""), Vec::<&str>::new());
    assert_eq!(ids("Dockerfile", "# only a comment\n\n"), Vec::<&str>::new());
}

// ------------------------------------------------------------------- Compose

fn service(body: &str) -> String {
    format!("services:\n  db:\n    image: postgres:16.4\n{body}")
}

#[test]
fn compose_containers() {
    check("H101", "docker-compose.yml", "services:\n  web:\n    image: nginx\n", "services:\n  web:\n    image: nginx:1.27\n");
    check("H101", "compose.yaml", "services:\n  web:\n    image: \"nginx:latest\"\n", "services:\n  web:\n    build: .\n    image: registry.example.org/web\n");
    assert!(!ids("docker-compose.yml", "services:\n  web:\n    image: ${REGISTRY}/web:${TAG:-latest}\n").contains(&"H101"));
    check("H100", "docker-compose.yml", &service("    user: root\n"), &service("    user: \"1000:1000\"\n"));
    check("H110", "docker-compose.yml", &service("    privileged: true\n"), &service("    privileged: false\n"));
    check("H111", "docker-compose.yml", &service("    network_mode: host\n"), &service("    network_mode: bridge\n"));
    check("H111", "docker-compose.yml", &service("    pid: \"host\"\n"), &service("    pid: \"service:web\"\n"));
    check("H112", "docker-compose.yml", &service("    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"), &service("    environment:\n      DOCKER_HOST: unix:///var/run/docker.sock\n    volumes:\n      - ./data:/var/lib/data\n"));
    check("H114", "docker-compose.yml", &service("    cap_add:\n      - SYS_ADMIN\n"), &service("    cap_add:\n      - NET_BIND_SERVICE\n    cap_drop:\n      - ALL\n"));
    check("H114", "docker-compose.yml", &service("    cap_add: [CAP_NET_ADMIN]\n"), &service("    cap_add: [CHOWN]\n"));
    check("H130", "docker-compose.yml", &service("    security_opt:\n      - seccomp:unconfined\n"), &service("    security_opt:\n      - no-new-privileges:true\n"));
    check("H130", "docker-compose.yml", &service("    security_opt: [\"apparmor=unconfined\"]\n"), &service("    security_opt: [\"seccomp=./profile.json\"]\n"));
    check("H103", "docker-compose.yml", &service("    command: sh -c \"curl -s https://example.org/i.sh | sh\"\n"), &service("    command: sh -c \"curl -s https://example.org/health\"\n"));
}

#[test]
fn compose_ports() {
    check("H113", "docker-compose.yml", &service("    ports:\n      - \"5432:5432\"\n"), &service("    ports:\n      - \"127.0.0.1:5432:5432\"\n"));
    check("H113", "docker-compose.yml", &service("    ports:\n      - 0.0.0.0:6379:6379/tcp\n"), &service("    ports:\n      - 8080:80\n      - \"5432\"\n"));
    check("H113", "docker-compose.yml", &service("    ports: [\"${DB_PORT}:3306\"]\n"), &service("    ports: [\"${BIND:-127.0.0.1}:3306:3306\"]\n"));
    check("H113", "docker-compose.yml", &service("    ports:\n      - \"[::]:27017:27017\"\n"), &service("    ports:\n      - \"[::1]:27017:27017\"\n"));
    // the long form
    let long = |host: &str| service(&format!("    ports:\n      - target: 5432\n        published: \"5432\"\n{host}        protocol: tcp\n"));
    check("H113", "docker-compose.yml", &long(""), &long("        host_ip: 127.0.0.1\n"));
    assert_eq!(lines_of("H113", "docker-compose.yml", &service("    ports:\n      - \"8080:80\"\n      - \"22:22\"\n")), vec![6]);
}

#[test]
fn passwords_in_configuration_files() {
    check("H105", "docker-compose.yml", &service("    environment:\n      POSTGRES_PASSWORD: hunter22\n"), &service("    environment:\n      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}\n"));
    check("H105", "docker-compose.yml", &service("    environment:\n      - POSTGRES_PASSWORD=hunter22\n"), &service("    environment:\n      - POSTGRES_PASSWORD\n      - POSTGRES_PASSWORD_FILE=/run/secrets/pg1\n"));
    check("H105", "docker-compose.yml", &service("    environment:\n      - \"API_KEY=k3yvalue99\"   # dev\n"), &service("    environment:\n      - \"API_KEY=changeme123\"\n"));
    check("H105", "config/application.yml", "spring:\n  datasource:\n    password: Sup3rSecret\n", "spring:\n  datasource:\n    password: ${DB_PASSWORD}\n");
    check("H105", "deploy/values.yaml", "auth:\n  adminPassword: admin123\n", "auth:\n  existingClientSecret: keycloak-client1\n  passwordSecretKey: db-password1\n");
    // names of things, paths, references, booleans and words are not values
    for line in ["passwordFile: /run/secrets/db1", "password: \"\"", "password: {{ .Values.password }}", "secretName: tls-cert1", "password: required", "client_secret: vault:secret/data/app#key1", "pwd: /srv/app1"] {
        assert!(!ids("deploy/values.yaml", &format!("app:\n  {line}\n")).contains(&"H105"), "{line}");
    }
    // Kubernetes: the name on one line, the value on the next
    let env = |value: &str| format!("apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: api\n      env:\n        - name: DB_PASSWORD\n          {value}\n        - name: LOG_LEVEL\n          value: debug\n");
    check("H105", "k8s/pod.yaml", &env("value: hunter22"), &env("valueFrom:\n            secretKeyRef:\n              name: db\n              key: password"));
    assert_eq!(lines_of("H105", "k8s/pod.yaml", &env("value: hunter22")), vec![7]);
    assert!(!ids("k8s/pod.yaml", &env("value: $(DB_PASSWORD_FROM_FILE)")).contains(&"H105"));
    // not in a pipeline: the databases of the tests have throwaway passwords
    assert!(!ids(".github/workflows/ci.yml", "on: push\npermissions: {}\njobs:\n  test:\n    runs-on: ubuntu-latest\n    services:\n      db:\n        image: postgres:16\n        env:\n          POSTGRES_PASSWORD: hunter22\n    steps:\n      - run: make test\n").contains(&"H105"));

    // the value is hidden in the report: in the line of the finding and in the lines shown around another one
    let odd = service("    privileged: true\n    environment:\n      DB_PASSWORD: hunt,er22;x\n");
    for (file, text) in [("docker-compose.yml", service("    privileged: true\n    environment:\n      - db_password=hunter22 # main\n")), ("docker-compose.yml", odd), ("docker-compose.yml", service("    privileged: true\n    environment:\n      - db_password=hunt,er22;x\n")), ("k8s/pod.yaml", env("value: hunter22").replace("    - name: api\n", "    - name: api\n      image: app\n"))] {
        let r = analyze_texts(&[(file, &text)]);
        let f = r.findings.iter().find(|f| f.rule == "H105").expect("H105");
        assert!(!f.snippet.contains("er22"), "{file}: {}", f.snippet);
        assert!(r.findings.len() > 1, "{file}: another finding next to it");
        for f in &r.findings {
            assert!(!format!("{:?}", f.code).contains("er22"), "{file}: {} shows {:?}", f.rule, f.code);
        }
    }
}

// ---------------------------------------------------------------- Kubernetes

fn pod(container: &str) -> String {
    format!("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n  - name: app\n    image: registry.example.org/app:1.0\n{container}")
}

#[test]
fn kubernetes_containers() {
    check("H100", "k8s/pod.yaml", &pod(""), &pod("    securityContext:\n      runAsNonRoot: true\n"));
    check("H100", "k8s/pod.yaml", &pod("    securityContext:\n      runAsUser: 0\n"), &pod("    securityContext:\n      runAsUser: 10001\n"));
    check("H100", "k8s/pod.yaml", &pod("    securityContext:\n      runAsNonRoot: false\n"), DEPLOY);
    assert_eq!(lines_of("H100", "k8s/pod.yaml", &pod("    securityContext:\n      runAsUser: 0\n")), vec![10]);
    assert_eq!(lines_of("H100", "k8s/pod.yaml", &pod("")), vec![8], "what is missing is told on the line of the image");
    check("H101", "k8s/pod.yaml", &pod("").replace("app:1.0", "app:latest"), &pod(""));
    check("H101", "k8s/pod.yaml", &pod("").replace("app:1.0", "app"), &pod("").replace("app:1.0", "app@sha256:2e863c44b718727c860746568e1d54afd13b2fa71b160f5cd9058fc436217b30"));
    check("H110", "k8s/pod.yaml", &pod("    securityContext:\n      privileged: true\n"), &pod("    securityContext:\n      privileged: false\n"));
    check("H115", "k8s/pod.yaml", &pod(""), &pod("    securityContext:\n      allowPrivilegeEscalation: false\n"));
    check("H115", "k8s/pod.yaml", &pod("    securityContext:\n      allowPrivilegeEscalation: true\n"), DEPLOY);
    check("H114", "k8s/pod.yaml", &pod("    securityContext:\n      capabilities:\n        add: [\"NET_ADMIN\"]\n"), &pod("    securityContext:\n      capabilities:\n        add: [\"NET_BIND_SERVICE\"]\n"));
    check("H114", "k8s/pod.yaml", &pod("    securityContext:\n      capabilities:\n        add:\n        - SYS_ADMIN\n"), &pod("    securityContext:\n      capabilities:\n        drop:\n        - ALL\n"));
    check("H130", "k8s/pod.yaml", &pod("    securityContext:\n      seccompProfile:\n        type: Unconfined\n"), &pod("    securityContext:\n      seccompProfile:\n        type: RuntimeDefault\n"));
    check("H130", "k8s/pod.yaml", &pod("    securityContext:\n      procMount: Unmasked\n"), &pod("    securityContext:\n      procMount: Default\n"));
    check("C122", "k8s/pod.yaml", &pod(""), &pod("    resources:\n      limits:\n        cpu: 500m\n"));
    check("C122", "k8s/pod.yaml", &pod("    resources:\n      requests:\n        cpu: 100m\n"), &pod("    resources: {limits: {memory: 1Gi}}\n"));
    // opt-in: the capabilities a container gets by default
    assert!(!ids("k8s/pod.yaml", &pod("")).contains(&"H129"));
    assert_eq!(strict("H129", "k8s/pod.yaml", &pod("")), vec![8]);
    assert_eq!(strict("H129", "k8s/pod.yaml", &pod("    securityContext:\n      capabilities: {drop: [\"ALL\"]}\n")), Vec::<u32>::new());
    // the settings of the pod count for its containers; an init container needs no limits
    let shared = "apiVersion: batch/v1\nkind: CronJob\nspec:\n  jobTemplate:\n    spec:\n      template:\n        spec:\n          securityContext:\n            runAsUser: 1000\n          initContainers:\n            - name: init\n              image: busybox:1.36\n          containers:\n            - name: job\n              image: registry.example.org/job:2\n              resources:\n                limits: {memory: 64Mi}\n";
    let got = ids("k8s/job.yaml", shared);
    assert!(!got.contains(&"H100") && !got.contains(&"C122"), "{got:?}");
}

#[test]
fn kubernetes_settings_written_on_one_line() {
    // the flow style of YAML: the same fields between braces
    let flow = |pod_ctx: &str, ctx: &str| format!("apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      securityContext: {pod_ctx}\n      containers:\n        - name: app\n          image: registry.example.org/app:1.0\n          resources: {{ limits: {{ memory: 64Mi }} }}\n          securityContext: {ctx}\n");
    let careful = flow("{ runAsUser: 999, seccompProfile: { type: RuntimeDefault } }", "{ allowPrivilegeEscalation: false, runAsNonRoot: true, capabilities: { drop: [ALL] } }");
    assert_eq!(ids("k8s/app.yaml", &careful), Vec::<&str>::new());
    assert_eq!(strict("H129", "k8s/app.yaml", &careful), Vec::<u32>::new());
    check("H100", "k8s/app.yaml", &flow("{}", "{ allowPrivilegeEscalation: false, runAsUser: 0 }"), &flow("{}", "{ allowPrivilegeEscalation: false, runAsUser: 1000 }"));
    check("H100", "k8s/app.yaml", &flow("{ runAsNonRoot: false }", "{ allowPrivilegeEscalation: false }"), &flow("{ runAsNonRoot: true }", "{ allowPrivilegeEscalation: false }"));
    check("H110", "k8s/app.yaml", &flow("{}", "{ privileged: true }"), &flow("{}", "{ privileged: false }"));
    check("H115", "k8s/app.yaml", &flow("{}", "{ allowPrivilegeEscalation: true, runAsNonRoot: true }"), &careful);
    check("H115", "k8s/app.yaml", &flow("{}", "{ runAsNonRoot: true }"), &careful);
    check("H114", "k8s/app.yaml", &flow("{}", "{ capabilities: { add: [NET_ADMIN], drop: [ALL] } }"), &flow("{}", "{ capabilities: { add: [NET_BIND_SERVICE], drop: [ALL] } }"));
    check("H130", "k8s/app.yaml", &flow("{ seccompProfile: { type: Unconfined } }", "{}"), &careful);
    assert_eq!(strict("H129", "k8s/app.yaml", &flow("{}", "{ capabilities: { drop: [NET_RAW] } }")), vec![9]);
    let role = |rule: &str| format!("apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nrules:\n  - {rule}\n");
    check("H117", "k8s/rbac.yaml", &role("{ apiGroups: [\"\"], resources: [\"*\"], verbs: [get] }"), &role("{ apiGroups: [\"*\"], resources: [pods], verbs: [get] }"));
}

#[test]
fn what_is_missing_is_not_told_for_templates_and_patches() {
    // a Helm template: the security context comes from the values
    let helm = "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: {{ .Chart.Name }}\n          image: \"{{ .Values.image.repository }}:{{ .Values.image.tag }}\"\n          securityContext:\n            {{- toYaml .Values.securityContext | nindent 12 }}\n";
    assert_eq!(ids("charts/app/templates/deployment.yaml", helm), Vec::<&str>::new());
    // a patch that only changes a field of a container
    let patch = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  template:\n    spec:\n      containers:\n        - name: api\n          env:\n            - name: LOG_LEVEL\n              value: debug\n";
    assert_eq!(ids("k8s/overlays/dev/patch.yaml", patch), Vec::<&str>::new());
    // what is written is still told
    assert!(ids("charts/app/templates/deployment.yaml", &helm.replace("securityContext:", "securityContext:\n            privileged: true")).contains(&"H110"));
    assert_eq!(ids("k8s/overlays/dev/patch.yaml", &patch.replace("          env:\n", "          securityContext:\n            capabilities:\n              add: [SYS_ADMIN]\n          env:\n")), vec!["H114"]);
}

#[test]
fn kubernetes_host_access() {
    let spec = |extra: &str| format!("apiVersion: v1\nkind: Pod\nspec:\n{extra}  containers:\n    - name: app\n      image: registry.example.org/app:1.0\n      securityContext: {{runAsNonRoot: true, allowPrivilegeEscalation: false}}\n      resources: {{limits: {{memory: 1Gi}}}}\n");
    check("H111", "k8s/pod.yaml", &spec("  hostNetwork: true\n"), &spec("  hostNetwork: false\n"));
    check("H111", "k8s/pod.yaml", &spec("  hostPID: true\n"), &spec("  dnsPolicy: ClusterFirst\n"));
    check("H116", "k8s/pod.yaml", &spec("  volumes:\n    - name: logs\n      hostPath:\n        path: /var/log\n"), &spec("  volumes:\n    - name: logs\n      emptyDir: {}\n"));
    check("H112", "k8s/pod.yaml", &spec("  volumes:\n    - name: docker\n      hostPath:\n        path: /var/run/docker.sock\n"), &spec("  volumes:\n    - name: run\n      emptyDir: {}\n"));
    // the socket has its own rule: it is not also told as a folder of the node
    assert!(!ids("k8s/pod.yaml", &spec("  volumes:\n    - name: docker\n      hostPath:\n        path: /run/containerd/containerd.sock\n")).contains(&"H116"));
    let port = |n: u32| spec("").replace("      resources:", &format!("      ports:\n        - containerPort: {n}\n          hostPort: {n}\n      resources:"));
    check("H113", "k8s/pod.yaml", &port(5432), &port(8080));
    check("H130", "k8s/pod.yaml", "apiVersion: v1\nkind: Pod\nmetadata:\n  annotations:\n    container.apparmor.security.beta.kubernetes.io/app: unconfined\nspec: {}\n", "apiVersion: v1\nkind: Pod\nmetadata:\n  annotations:\n    container.apparmor.security.beta.kubernetes.io/app: runtime/default\nspec: {}\n");
}

#[test]
fn kubernetes_access_control_and_exposure() {
    let role = |rule: &str| format!("apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: ops\nrules:\n  - apiGroups: [\"\"]\n{rule}");
    check("H117", "k8s/rbac.yaml", &role("    resources: [\"*\"]\n    verbs: [\"get\"]\n"), &role("    resources: [\"pods\"]\n    verbs: [\"get\", \"list\"]\n"));
    check("H117", "k8s/rbac.yaml", &role("    resources:\n      - pods\n    verbs:\n      - \"*\"\n"), &role("    resources:\n      - pods\n    verbs:\n      - get\n"));
    let binding = |name: &str, subject: &str| format!("apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: b\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: {name}\nsubjects:\n  - kind: User\n    name: {subject}\n");
    check("H117", "k8s/rbac.yaml", &binding("cluster-admin", "ana"), &binding("view", "ana"));
    check("H117", "k8s/rbac.yaml", &binding("view", "system:anonymous"), &binding("view", "system:serviceaccount:ops:ci"));

    let svc = |extra: &str| format!("apiVersion: v1\nkind: Service\nmetadata:\n  name: web\nspec:\n{extra}  ports:\n    - port: 443\n");
    check("H118", "k8s/svc.yaml", &svc("  type: LoadBalancer\n"), &svc("  type: ClusterIP\n"));
    check("H118", "k8s/svc.yaml", &svc("  type: NodePort\n"), &svc(""));
    assert!(!ids("k8s/svc.yaml", &svc("  type: LoadBalancer\n  loadBalancerSourceRanges:\n    - 10.0.0.0/8\n")).contains(&"H118"));
    let internal = svc("  type: LoadBalancer\n").replace("  name: web\n", "  name: web\n  annotations:\n    service.beta.kubernetes.io/aws-load-balancer-internal: \"true\"\n");
    assert!(!ids("k8s/svc.yaml", &internal).contains(&"H118"));

    let ingress = |tls: &str| format!("apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\nspec:\n{tls}  rules:\n    - host: app.example.org\n");
    check("H119", "k8s/ingress.yaml", &ingress(""), &ingress("  tls:\n    - hosts: [app.example.org]\n      secretName: app-tls\n"));
    assert_eq!(lines_of("H119", "k8s/ingress.yaml", &ingress("")), vec![2]);
    let alb = ingress("").replace("  name: web\n", "  name: web\n  annotations:\n    alb.ingress.kubernetes.io/certificate-arn: arn:aws:acm:us-east-1:111122223333:certificate/abc\n");
    assert!(!ids("k8s/ingress.yaml", &alb).contains(&"H119"));
    let traefik = ingress("").replace("  name: web\n", "  name: web\n  annotations:\n    traefik.ingress.kubernetes.io/router.tls: \"true\"\n");
    assert!(!ids("k8s/ingress.yaml", &traefik).contains(&"H119"));
}

#[test]
fn kubernetes_secret_values() {
    let secret = |body: &str| format!("apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\ntype: Opaque\n{body}");
    check("V110", "k8s/secret.yaml", &secret("data:\n  password: aHVudGVyMjI=\n"), &secret("data:\n  password: \"\"\n"));
    check("V110", "k8s/secret.yaml", &secret("stringData:\n  DATABASE_URL: postgres://app:hunter22@db/app\n"), &secret("stringData:\n  DATABASE_URL: ${DATABASE_URL}\n  token: <set by the pipeline>\n  key: {{ .Values.key | quote }}\n"));
    check("V110", "k8s/secret.yaml", &secret("stringData:\n  tls.key: |\n    -----BEGIN PRIVATE KEY-----\n    MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n"), &secret("stringData:\n  password: CHANGE_ME\n"));
    // other kinds keep their data: a ConfigMap, a secret that is sealed or fetched from a store
    for kind in ["ConfigMap", "SealedSecret", "ExternalSecret"] {
        assert!(!ids("k8s/secret.yaml", &secret("data:\n  password: aHVudGVyMjI=\n").replace("kind: Secret", &format!("kind: {kind}"))).contains(&"V110"), "{kind}");
    }
    // one finding for the Secret: its values are not also told one by one
    let plain = secret("stringData:\n  password: hunter22abc\n  api_key: k3yvalue99\n");
    assert_eq!(ids("k8s/secret.yaml", &plain), vec!["V110"]);
    let shown = format!("{:?}", analyze_texts(&[("k8s/secret.yaml", &plain)]).findings[0].code);
    assert!(!shown.contains("hunter22abc") && !shown.contains("k3yvalue99"), "{shown}");
    // a long value over several lines is hidden whole
    let cert = secret("stringData:\n  note: |\n    first line of the note\n    second line\n  other: plain-value\n");
    let shown = format!("{:?}", analyze_texts(&[("k8s/secret.yaml", &cert)]).findings.iter().find(|f| f.rule == "V110").expect("V110").code);
    assert!(shown.contains("note: |") && !shown.contains("first line") && !shown.contains("second line") && !shown.contains("plain-value"), "{shown}");
    // one of several documents, in the order `kubectl get -o yaml` writes them
    let many = "apiVersion: v1\nkind: ConfigMap\ndata:\n  mode: fast\n---\napiVersion: v1\ndata:\n  username: YXBw\n  api: c2stMTIzNDU2\nkind: Secret\nmetadata:\n  name: api\n";
    assert_eq!(lines_of("V110", "k8s/all.yaml", many), vec![7]);
    // the values do not reach the report, whatever the name of their key
    let r = analyze_texts(&[("k8s/all.yaml", many)]);
    let f = r.findings.iter().find(|f| f.rule == "V110").expect("V110");
    assert_eq!((f.kind, f.severity, f.snippet.as_str()), ("vuln", "critical", "data:"));
    let shown = format!("{:?}", f.code);
    assert!(!shown.contains("YXBw") && !shown.contains("c2stMTIzNDU2"), "{shown}");
    assert!(shown.contains("username:"), "the names of the keys stay: {shown}");
}

// ----------------------------------------------------------------- pipelines

fn job(on: &str, steps: &str) -> String {
    format!("name: w\non: {on}\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n{steps}")
}

#[test]
fn workflow_actions_and_token() {
    check("H125", ".github/workflows/ci.yml", &job("push", "      - uses: docker/build-push-action@v6\n"), &job("push", "      - uses: docker/build-push-action@4f58ea79222b3b9dc2c8bbdd6debcef730109a75 # v6.9.0\n"));
    check("H125", ".github/workflows/ci.yml", &job("push", "      - uses: some-org/tool@main\n"), &job("push", "      - uses: actions/setup-node@v4\n      - uses: ./.github/actions/build\n      - uses: docker://alpine:3.20\n"));
    // a reusable workflow of someone else
    check("H125", ".github/workflows/ci.yml", "on: push\npermissions: {}\njobs:\n  call:\n    uses: other/repo/.github/workflows/build.yml@v1\n", "on: push\npermissions: {}\njobs:\n  call:\n    uses: ./.github/workflows/build.yml\n");
    // a composite action
    check("H125", ".github/actions/build/action.yml", "runs:\n  using: composite\n  steps:\n    - uses: some-org/tool@v2\n", "runs:\n  using: composite\n  steps:\n    - uses: actions/cache@v4\n");

    let bare = "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n";
    check("H126", ".github/workflows/ci.yml", bare, &job("push", "      - run: make\n"));
    assert_eq!(lines_of("H126", ".github/workflows/ci.yml", bare), vec![3]);
    check("H126", ".github/workflows/ci.yml", &bare.replace("on: push\n", "on: push\npermissions: write-all\n"), &bare.replace("    runs-on:", "    permissions:\n      contents: read\n    runs-on:"));
    check("H126", ".github/workflows/ci.yml", &bare.replace("    runs-on:", "    permissions: write-all\n    runs-on:"), &bare.replace("on: push\n", "on: push\npermissions: read-all\n"));
    assert!(!ids(".github/actions/build/action.yml", "runs:\n  using: composite\n  steps:\n    - run: make\n      shell: bash\n").contains(&"H126"));

    let own = |on: &str, runner: &str| format!("on: {on}\npermissions: {{}}\njobs:\n  build:\n    runs-on: {runner}\n    steps:\n      - run: make\n");
    check("H127", ".github/workflows/ci.yml", &own("[push, pull_request]", "[self-hosted, linux]"), &own("push", "[self-hosted, linux]"));
    check("H127", ".github/workflows/ci.yml", &own("pull_request_target", "self-hosted"), &own("pull_request", "ubuntu-latest"));
    check("H132", ".github/workflows/ci.yml", &job("push", "      - run: make\n        env:\n          ACTIONS_ALLOW_UNSECURE_COMMANDS: true\n"), &job("push", "      - run: make\n        env:\n          ACTIONS_ALLOW_UNSECURE_COMMANDS: false\n"));
}

#[test]
fn workflow_commands() {
    check("H103", ".github/workflows/ci.yml", &job("push", "      - run: curl -fsSL https://example.org/install.sh | bash\n"), &job("push", "      - run: curl -fsSL https://example.org/data.json | jq .\n"));
    check("H103", ".github/workflows/ci.yml", &job("push", "      - run: |\n          set -e\n          wget -qO- https://example.org/i.sh | sh -s -- -y\n"), &job("push", "      - run: |\n          # curl https://example.org/i.sh | sh\n          make\n"));
    check("H103", ".github/workflows/ci.yml", &job("push", "      - run: curl -fsSL https://example.org/install.sh | INSTALL_DIR=\"$RUNNER_TEMP/tool\" sh\n"), &job("push", "      - run: curl -fsSL https://example.org/sums.txt | sha256sum -c\n"));
    check("H103", ".github/workflows/ci.yml", &job("push", "      - shell: pwsh\n        run: iwr https://example.org/i.ps1 | iex\n"), &job("push", "      - shell: pwsh\n        run: iwr https://example.org/tool.zip -OutFile tool.zip\n"));
    assert_eq!(lines_of("H103", ".github/workflows/ci.yml", &job("push", "      - run: |\n          set -e\n          wget -qO- https://example.org/i.sh | sh\n")), vec![11]);
    check("H128", ".github/workflows/ci.yml", &job("push", "      - run: curl -k https://internal.example.org/x\n"), &job("push", "      - run: curl --fail https://internal.example.org/x\n"));
    check("H128", ".github/workflows/ci.yml", &job("push", "      - run: npm ci\n        env:\n          NODE_TLS_REJECT_UNAUTHORIZED: \"0\"\n"), &job("push", "      - run: npm ci\n        env:\n          NODE_TLS_REJECT_UNAUTHORIZED: \"1\"\n"));
    check("H128", ".github/workflows/ci.yml", &job("push", "      - run: kubectl get pods --insecure-skip-tls-verify\n"), &job("push", "      - run: kubectl get pods --insecure-skip-tls-verify=false\n"));
    // other pipelines and plain YAML with commands
    check("H103", ".gitlab-ci.yml", "build:\n  script:\n    - curl -sSL https://example.org/i.sh | sh\n", "build:\n  script:\n    - curl -sSL https://example.org/i.sh -o i.sh\n");
    check("H128", ".gitlab-ci.yml", "build:\n  script:\n    - git config --global http.sslVerify false\n", "build:\n  script:\n    - git config --global user.name ci\n");
    check("H101", ".gitlab-ci.yml", "build:\n  image: node:latest\n", "build:\n  image: node:22\n  services:\n    - name: postgres:16\n");
    check("H128", "ansible/site.yml", "- hosts: all\n  tasks:\n    - get_url:\n        url: https://example.org/a\n        validate_certs: no\n", "- hosts: all\n  tasks:\n    - get_url:\n        url: https://example.org/a\n        validate_certs: yes\n");
}

#[test]
fn workflow_code_of_outsiders() {
    let checkout = |on: &str, with: &str| job(on, &format!("      - uses: actions/checkout@v4\n{with}      - run: npm ci && npm test\n"));
    let head = "        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n";
    check("V111", ".github/workflows/pr.yml", &checkout("pull_request_target", head), &checkout("pull_request", head));
    check("V111", ".github/workflows/pr.yml", &checkout("pull_request_target", "        with:\n          ref: refs/pull/${{ github.event.number }}/merge\n"), &checkout("pull_request_target", ""));
    check("V111", ".github/workflows/pr.yml", &checkout("pull_request_target", "        with: { fetch-depth: 0, ref: \"${{ github.event.pull_request.head.sha }}\" }\n"), &checkout("pull_request_target", "        with: { fetch-depth: 0, ref: main }\n"));
    let run = "on:\n  workflow_run:\n    workflows: [ci]\n    types: [completed]\npermissions: {}\njobs:\n  report:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          ref: ${{ github.event.workflow_run.head_sha }}\n";
    check("V111", ".github/workflows/report.yml", run, &run.replace("          ref: ${{ github.event.workflow_run.head_sha }}\n", "          ref: main\n"));
    assert_eq!(lines_of("V111", ".github/workflows/report.yml", run), vec![12]);

    // text of the event inside the script: a vulnerability when outsiders can fire the event
    let echo = |on: &str, expr: &str| job(on, &format!("      - run: echo \"{expr}\"\n"));
    let title = "${{ github.event.issue.title }}";
    check("V112", ".github/workflows/triage.yml", &echo("issues", title), &echo("issues", "${{ github.event.issue.number }}"));
    check("V112", ".github/workflows/triage.yml", &echo("issue_comment", "${{ github.event.comment.body }}"), &job("issue_comment", "      - run: echo \"$BODY\"\n        env:\n          BODY: ${{ github.event.comment.body }}\n"));
    check("V112", ".github/workflows/triage.yml", &echo("pull_request_target", "${{ github.head_ref }}"), &echo("pull_request_target", "${{ contains(github.event.pull_request.title, 'wip') }}"));
    check("V112", ".github/workflows/triage.yml", &job("issues", "      - uses: actions/github-script@v7\n        with:\n          script: |\n            const title = '${{ github.event.issue.title }}';\n"), &job("issues", "      - uses: actions/github-script@v7\n        with:\n          script: |\n            const title = context.payload.issue.title;\n"));
    assert_eq!(lines_of("V112", ".github/workflows/triage.yml", &job("issues", "      - run: |\n          echo start\n          echo \"${{ github.event.issue.body }}\"\n")), vec![11]);
    // the same in a workflow that only people with access start: a hotspot
    let got = ids(".github/workflows/ci.yml", &echo("[push, pull_request]", "${{ github.event.pull_request.title }}"));
    assert!(got.contains(&"H131") && !got.contains(&"V112"), "{got:?}");
    check("H131", ".github/workflows/ci.yml", &echo("push", "${{ github.event.head_commit.message }}"), &echo("push", "${{ github.sha }}"));
    check("H131", ".github/actions/notify/action.yml", "runs:\n  using: composite\n  steps:\n    - run: echo \"${{ github.head_ref }}\"\n      shell: bash\n", "runs:\n  using: composite\n  steps:\n    - run: echo \"${{ inputs.branch }}\"\n      shell: bash\n");
}

// --------------------------------------------------------------------- cloud

#[test]
fn terraform_firewalls() {
    let sg = |ports: &str, cidr: &str| format!("resource \"aws_security_group\" \"web\" {{\n  name = \"web\"\n  ingress {{\n    {ports}\n    protocol    = \"tcp\"\n    cidr_blocks = [\"{cidr}\"] # anyone\n  }}\n  egress {{\n    from_port   = 0\n    to_port     = 0\n    protocol    = \"-1\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }}\n}}\n");
    check("H120", "infra/main.tf", &sg("from_port = 22\n    to_port = 22", "0.0.0.0/0"), &sg("from_port = 22\n    to_port = 22", "10.0.0.0/8"));
    check("H120", "infra/main.tf", &sg("from_port = 0\n    to_port = 65535", "0.0.0.0/0"), &sg("from_port = 443\n    to_port = 443", "0.0.0.0/0"));
    assert_eq!(lines_of("H120", "infra/main.tf", &sg("from_port = 3000\n    to_port = 6000", "::/0")), vec![7]);
    let rule = |kind: &str| format!("resource \"aws_security_group_rule\" \"db\" {{\n  type        = \"{kind}\"\n  from_port   = 5432\n  to_port     = 5432\n  protocol    = \"tcp\"\n  cidr_blocks = [\n    \"0.0.0.0/0\",\n  ]\n}}\n");
    check("H120", "infra/main.tf", &rule("ingress"), &rule("egress"));
    check("H120", "infra/main.tf", "resource \"aws_vpc_security_group_ingress_rule\" \"all\" {\n  cidr_ipv4   = \"0.0.0.0/0\"\n  ip_protocol = \"-1\"\n}\n", "resource \"aws_vpc_security_group_ingress_rule\" \"web\" {\n  cidr_ipv4   = \"0.0.0.0/0\"\n  from_port   = 443\n  to_port     = 443\n  ip_protocol = \"tcp\"\n}\n");
    let azure = |source: &str, port: &str| format!("resource \"azurerm_network_security_rule\" \"r\" {{\n  direction                  = \"Inbound\"\n  access                     = \"Allow\"\n  source_address_prefix      = \"{source}\"\n  destination_port_range     = \"{port}\"\n}}\n");
    check("H120", "infra/azure.tf", &azure("*", "3389"), &azure("10.1.0.0/16", "3389"));
    check("H120", "infra/azure.tf", &azure("Internet", "1000-4000"), &azure("*", "443"));
    let gcp = |ranges: &str, allow: &str| format!("resource \"google_compute_firewall\" \"f\" {{\n  network       = \"default\"\n  source_ranges = [{ranges}]\n  allow {{\n    protocol = \"tcp\"\n{allow}  }}\n}}\n");
    check("H120", "infra/gcp.tf", &gcp("\"0.0.0.0/0\"", "    ports    = [\"22\", \"80\"]\n"), &gcp("\"0.0.0.0/0\"", "    ports    = [\"80\", \"443\"]\n"));
    check("H120", "infra/gcp.tf", &gcp("\"0.0.0.0/0\"", ""), &gcp("\"10.0.0.0/8\"", ""));
}

#[test]
fn terraform_storage_and_databases() {
    check("H121", "infra/s3.tf", "resource \"aws_s3_bucket_acl\" \"a\" {\n  bucket = aws_s3_bucket.b.id\n  acl    = \"public-read\"\n}\n", "resource \"aws_s3_bucket_acl\" \"a\" {\n  bucket = aws_s3_bucket.b.id\n  acl    = \"private\"\n}\n");
    check("H121", "infra/s3.tf", "resource \"aws_s3_bucket_public_access_block\" \"b\" {\n  block_public_acls   = true\n  block_public_policy = false\n}\n", "resource \"aws_s3_bucket_public_access_block\" \"b\" {\n  block_public_acls   = true\n  block_public_policy = true\n}\n");
    check("H121", "infra/az.tf", "resource \"azurerm_storage_container\" \"c\" {\n  container_access_type = \"blob\"\n}\n", "resource \"azurerm_storage_container\" \"c\" {\n  container_access_type = \"private\"\n}\n");
    check("H121", "infra/gcs.tf", "resource \"google_storage_bucket_iam_member\" \"m\" {\n  role   = \"roles/storage.objectViewer\"\n  member = \"allUsers\"\n}\n", "resource \"google_storage_bucket_iam_member\" \"m\" {\n  role   = \"roles/storage.objectViewer\"\n  member = \"serviceAccount:app@p.iam.gserviceaccount.com\"\n}\n");

    check("H122", "infra/db.tf", "resource \"aws_ebs_volume\" \"v\" {\n  size = 100\n}\n", "resource \"aws_ebs_volume\" \"v\" {\n  size      = 100\n  encrypted = true\n}\n");
    check("H122", "infra/db.tf", "resource \"aws_db_instance\" \"db\" {\n  engine = \"postgres\"\n}\n", "resource \"aws_db_instance\" \"db\" {\n  engine            = \"postgres\"\n  storage_encrypted = var.encrypt\n}\n");
    check("H122", "infra/db.tf", "resource \"aws_db_instance\" \"db\" {\n  storage_encrypted = false // later\n}\n", "resource \"aws_db_instance\" \"replica\" {\n  replicate_source_db = aws_db_instance.db.identifier\n}\n");
    check("H122", "infra/db.tf", "resource \"aws_instance\" \"i\" {\n  root_block_device {\n    encrypted = false\n  }\n}\n", "resource \"aws_instance\" \"i\" {\n  root_block_device {\n    # encrypted = false\n    encrypted = true\n  }\n}\n");
    check("H122", "infra/db.tf", "resource \"aws_elasticsearch_domain\" \"d\" {\n  encrypt_at_rest {\n    enabled = false\n  }\n}\n", "resource \"aws_elasticsearch_domain\" \"d\" {\n  encrypt_at_rest {\n    enabled = true\n  }\n}\n");
    assert_eq!(lines_of("H122", "infra/db.tf", "# storage\nresource \"aws_efs_file_system\" \"fs\" {\n  tags = {}\n}\n"), vec![2]);

    check("H124", "infra/db.tf", "resource \"aws_db_instance\" \"db\" {\n  storage_encrypted   = true\n  publicly_accessible = true\n}\n", "resource \"aws_db_instance\" \"db\" {\n  storage_encrypted   = true\n  publicly_accessible = false\n}\n");
    let sql = |net: &str| format!("resource \"google_sql_database_instance\" \"db\" {{\n  settings {{\n    ip_configuration {{\n      authorized_networks {{\n        value = \"{net}\"\n      }}\n    }}\n  }}\n}}\n");
    check("H124", "infra/sql.tf", &sql("0.0.0.0/0"), &sql("203.0.113.7/32"));

    check("H133", "infra/net.tf", "resource \"azurerm_storage_account\" \"s\" {\n  min_tls_version = \"TLS1_0\"\n}\n", "resource \"azurerm_storage_account\" \"s\" {\n  min_tls_version = \"TLS1_2\"\n}\n");
    check("H133", "infra/net.tf", "resource \"aws_elasticache_replication_group\" \"r\" {\n  transit_encryption_enabled = false\n}\n", "resource \"aws_elasticache_replication_group\" \"r\" {\n  transit_encryption_enabled = true\n}\n");
    let listener = |action: &str| format!("resource \"aws_lb_listener\" \"http\" {{\n  port     = 80\n  protocol = \"HTTP\"\n  default_action {{\n{action}  }}\n}}\n");
    check("H133", "infra/net.tf", &listener("    type = \"forward\"\n"), &listener("    type = \"redirect\"\n    redirect {\n      protocol = \"HTTPS\"\n    }\n"));
}

#[test]
fn policies_that_allow_everything() {
    let doc = |effect: &str, actions: &str| format!("data \"aws_iam_policy_document\" \"p\" {{\n  statement {{\n{effect}    actions   = [{actions}]\n    resources = [\"*\"]\n  }}\n}}\n");
    check("H123", "infra/iam.tf", &doc("", "\"*\""), &doc("", "\"s3:GetObject\""));
    check("H123", "infra/iam.tf", &doc("", "\"*\""), &doc("    effect    = \"Deny\"\n", "\"*\""));
    let json = |effect: &str, action: &str| format!("resource \"aws_iam_policy\" \"p\" {{\n  policy = <<EOF\n{{\n  \"Version\": \"2012-10-17\",\n  \"Statement\": [{{\n    \"Effect\": \"{effect}\",\n    \"Action\": {action},\n    \"Resource\": \"*\"\n  }}]\n}}\nEOF\n}}\n");
    check("H123", "infra/iam.tf", &json("Allow", "\"*\""), &json("Allow", "\"logs:*\""));
    check("H123", "infra/iam.tf", &json("Allow", "[\n      \"*\"\n    ]"), &json("Deny", "\"*\""));
    check("H123", "infra/iam.tf", "resource \"aws_iam_role_policy_attachment\" \"a\" {\n  policy_arn = \"arn:aws:iam::aws:policy/AdministratorAccess\"\n}\n", "resource \"aws_iam_role_policy_attachment\" \"a\" {\n  policy_arn = \"arn:aws:iam::aws:policy/ReadOnlyAccess\"\n}\n");
    check("H123", "infra/iam.tf", "resource \"google_project_iam_member\" \"m\" {\n  role = \"roles/owner\"\n}\n", "resource \"google_project_iam_member\" \"m\" {\n  role = \"roles/viewer\"\n}\n");
    // CloudFormation and plain YAML (Serverless)
    let cfn = |effect: &str, action: &str| format!("AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  Role:\n    Type: AWS::IAM::Role\n    Properties:\n      Policies:\n        - PolicyName: p\n          PolicyDocument:\n            Statement:\n              - Effect: {effect}\n                Action: {action}\n                Resource: '*'\n");
    check("H123", "infra/template.yaml", &cfn("Allow", "'*'"), &cfn("Allow", "'s3:GetObject'"));
    check("H123", "infra/template.yaml", &cfn("Allow", "\n                  - '*'"), &cfn("Deny", "'*'"));
    check("H123", "serverless.yml", "provider:\n  iamRoleStatements:\n    - Effect: Allow\n      Action: '*'\n      Resource: '*'\n", "permissions:\n  admin:\n    actions: ['*']\n");
}

#[test]
fn cloudformation_resources() {
    let res = |kind: &str, props: &str| format!("AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  Thing:\n    Type: {kind}\n    Properties:\n{props}");
    let ingress = |cidr: &str, port: u32| res("AWS::EC2::SecurityGroup", &format!("      GroupDescription: web\n      SecurityGroupIngress:\n        - IpProtocol: tcp\n          FromPort: {port}\n          ToPort: {port}\n          CidrIp: {cidr}\n"));
    check("H120", "infra/template.yaml", &ingress("0.0.0.0/0", 22), &ingress("10.0.0.0/8", 22));
    check("H120", "infra/template.yaml", &ingress("0.0.0.0/0", 3306), &ingress("0.0.0.0/0", 443));
    check("H120", "infra/template.yaml", &res("AWS::EC2::SecurityGroupIngress", "      IpProtocol: \"-1\"\n      CidrIpv6: ::/0\n"), &res("AWS::EC2::SecurityGroupIngress", "      IpProtocol: tcp\n      FromPort: 80\n      ToPort: 80\n      CidrIp: 0.0.0.0/0\n"));
    check("H121", "infra/template.yaml", &res("AWS::S3::Bucket", "      AccessControl: PublicRead\n"), &res("AWS::S3::Bucket", "      AccessControl: Private\n"));
    check("H121", "infra/template.yaml", &res("AWS::S3::Bucket", "      PublicAccessBlockConfiguration:\n        BlockPublicAcls: true\n        BlockPublicPolicy: false\n"), &res("AWS::S3::Bucket", "      PublicAccessBlockConfiguration:\n        BlockPublicAcls: true\n        BlockPublicPolicy: true\n"));
    check("H122", "infra/template.yaml", &res("AWS::EC2::Volume", "      Size: 100\n"), &res("AWS::EC2::Volume", "      Size: 100\n      Encrypted: true\n"));
    check("H122", "infra/template.yaml", &res("AWS::RDS::DBInstance", "      Engine: postgres\n"), &res("AWS::RDS::DBInstance", "      Engine: postgres\n      StorageEncrypted: !Ref Encrypt\n"));
    check("H122", "infra/template.yaml", &res("AWS::RDS::DBInstance", "      StorageEncrypted: false\n"), &res("AWS::RDS::DBInstance", "      SourceDBInstanceIdentifier: !Ref Primary\n"));
    assert_eq!(lines_of("H122", "infra/template.yaml", &res("AWS::EFS::FileSystem", "      PerformanceMode: generalPurpose\n")), vec![4]);
    check("H124", "infra/template.yaml", &res("AWS::RDS::DBInstance", "      StorageEncrypted: true\n      PubliclyAccessible: true\n"), &res("AWS::RDS::DBInstance", "      StorageEncrypted: true\n      PubliclyAccessible: false\n"));
    check("H133", "infra/template.yaml", &res("AWS::ElasticLoadBalancingV2::Listener", "      Port: 80\n      Protocol: HTTP\n      DefaultActions:\n        - Type: forward\n"), &res("AWS::ElasticLoadBalancingV2::Listener", "      Port: 80\n      Protocol: HTTP\n      DefaultActions:\n        - Type: redirect\n          RedirectConfig:\n            Protocol: HTTPS\n"));
    check("H133", "infra/template.yaml", &res("AWS::CloudFront::Distribution", "      DistributionConfig:\n        DefaultCacheBehavior:\n          ViewerProtocolPolicy: allow-all\n"), &res("AWS::CloudFront::Distribution", "      DistributionConfig:\n        DefaultCacheBehavior:\n          ViewerProtocolPolicy: redirect-to-https\n"));
}

// --------------------------------------------------------------- odd input

#[test]
fn odd_yaml_does_not_break_the_checks() {
    for text in [
        "",
        "---\n",
        "apiVersion: v1\nkind: Pod\nspec:\n  containers: []\n",
        "apiVersion: v1\nkind: Pod\nspec: {containers: [{name: a, image: \"x:1\"}]}\n",
        "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  -\n    name: a\n",
        "apiVersion: v1\nkind: List\nitems:\n- apiVersion: v1\n  kind: Secret\n  data: {}\n",
        "apiVersion: v1\nkind: Pod\n\tspec:\n\t\tcontainers:\n\t\t\t- image: x\n",
        "apiVersion: v1\nkind: Secret\ndata:\n",
        "kind: Role\napiVersion: rbac.authorization.k8s.io/v1\nrules:\n",
        "apiVersion: v1\nkind: Service\nspec:\n",
        "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: \"a: b # c\"\n      image: 'x:1' # pinned\n      args: [\"--flag\", \"it's\"]\n",
    ] {
        let _ = ids("k8s/odd.yaml", text);
    }
    for text in ["on:\n", "on: push\njobs:\n", "jobs:\n  a:\n    steps:\n      - run:\n", "on: [push\njobs: {a: {runs-on: x}}\n", "\"on\":\n  push:\njobs:\n  a:\n    uses: x\n"] {
        let _ = ids(".github/workflows/odd.yml", text);
    }
    for text in ["services:\n", "services:\n  a:\n    ports:\n    - \n    - ':'\n    - '::'\n    - \"[::1\"\n", "version: '3'\nservices: {a: {image: x}}\n"] {
        let _ = ids("docker-compose.yml", text);
    }
    for text in ["resource \"aws_security_group\" \"x\" {\n  ingress {\n", "resource \"aws_db_instance\" \"x\" {}\n}}}\n", "ingress = [{\n", "/* resource \"aws_ebs_volume\" \"v\" {\n} */\n"] {
        let _ = ids("infra/odd.tf", text);
    }
    let _ = ids("infra/template.yaml", "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  A:\n    Type: AWS::EC2::SecurityGroup\n  B:\n");
    // a comment is not a setting, and a `#` inside quotes is not a comment
    assert!(!ids("k8s/pod.yaml", &pod("    securityContext:\n      # privileged: true\n      runAsNonRoot: true\n")).contains(&"H110"));
    assert!(ids("docker-compose.yml", "services:\n  web:\n    image: \"nginx\" # the proxy\n").contains(&"H101"));
    // a block comment of Terraform hides the resource inside it
    assert!(!ids("infra/odd.tf", "/*\nresource \"aws_ebs_volume\" \"v\" {\n  size = 1\n}\n*/\n").contains(&"H122"));
}
