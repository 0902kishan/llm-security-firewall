# Cloud Run deployment and GitHub handoff

Deploy only the synthetic mock demo. Cloud Run IAM is the access control: the app has no per-user authorization, abuse controls, or tenant isolation. Do not grant `allUsers` or disable the Cloud Run invoker IAM check. Judges can watch the authenticated demo, use the local fallback, or be granted explicit Invoker access if you have permission.

## Publish the checked local commit

```sh
cd /home/user/LLM-Security-Firewall
gh auth login --hostname github.com --web --git-protocol https
gh auth setup-git
gh repo create llm-security-firewall --public --source=. --remote=origin --push
```

If the name already exists, inspect its ownership and content before adding it as a remote. Do not force-push. Verify the remote commit and URL:

```sh
gh repo view --json url,visibility --jq '.url + " · " + .visibility'
local_sha=$(git rev-parse HEAD)
remote_sha=$(git ls-remote origin refs/heads/main | cut -f1)
test "$local_sha" = "$remote_sha"
```

## Google authentication and preflight

```sh
export PATH="$HOME/.local/share/firewall-gcloud/google-cloud-sdk/bin:$PATH"
gcloud auth login
gcloud config set project YOUR_PROJECT_ID
PROJECT_ID=$(gcloud config get-value project)
REGION=us-central1
SERVICE=llm-security-firewall

gcloud billing projects describe "$PROJECT_ID" --format='value(billingEnabled)'
gcloud services list --enabled --project "$PROJECT_ID" --format='value(config.name)' \
  | grep -E '^(run|cloudbuild|artifactregistry)\.googleapis\.com$'
```

Continue only with an approved billing-enabled project. The account needs Cloud Run source deployment and build permissions, including access to the selected build and runtime service accounts. Enabling APIs and running builds can incur charges. If an approved project is missing a required API, enable it:

```sh
gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com \
  --project "$PROJECT_ID"
```

## Deploy the private service

```sh
cd /home/user/LLM-Security-Firewall
gcloud meta list-files-for-upload

gcloud run deploy "$SERVICE" --project "$PROJECT_ID" --region "$REGION" --source . \
  --no-allow-unauthenticated --invoker-iam-check \
  --port 8080 --cpu 1 --memory 512Mi --timeout 30s --concurrency 4 \
  --min-instances 0 --max-instances 1 \
  --set-env-vars FIREWALL_CLOUD_DEMO=1,FIREWALL_PROVIDER=mock,FIREWALL_BLOCK_SCORE=65,FIREWALL_PII_MODE=redact,FIREWALL_DATABASE=/tmp/firewall/audit.sqlite3

SERVICE_URL=$(gcloud run services describe "$SERVICE" --project "$PROJECT_ID" --region "$REGION" --format='value(status.url)')
printf '%s\n' "$SERVICE_URL"
gcloud run services get-iam-policy "$SERVICE" --project "$PROJECT_ID" --region "$REGION" \
  --flatten='bindings[].members' --format='table(bindings.role,bindings.members)'
```

Review the IAM policy and any inherited access. A new service should not expose its dashboard or API without identity. No local Docker daemon is needed for `--source` (Cloud Build builds the Dockerfile). Cloud mode rejects external providers at startup and omits `/docs`, `/redoc` and `/openapi.json`. The container runs as a non-root user, listens on `0.0.0.0:$PORT`, and contains only runtime code and the synthetic corpus.

## Verify and demo

```sh
# Expect the unauthenticated request to be rejected (typically 401 or 403).
curl -sS -o /dev/null -w '%{http_code}\n' "$SERVICE_URL/health"

# An Invoker-authorized gcloud identity is required. Do not print its token.
FIREWALL_DEMO_ID_TOKEN="$(gcloud auth print-identity-token)" \
  .venv/bin/python scripts/verify_demo.py "$SERVICE_URL" --cloud

# Authenticated local browser handoff. Keep the proxy bound to loopback.
gcloud run services proxy "$SERVICE" --project "$PROJECT_ID" --region "$REGION" --port 8767
```

Open `http://127.0.0.1:8767/` for the proxied browser demo. The verifier checks the actual HTTPS endpoint, assets, allowed/blocked/redacted requests, withheld output, and matching audit events. If the caller lacks Invoker permission, have the project owner grant the approved identity `roles/run.invoker` on this service. Never work around IAM by making the prototype public. For a container-only check with an available local Docker daemon, run `docker build -t firewall-demo .` and `docker run --rm -p 127.0.0.1:8766:8080 firewall-demo`.

SQLite on Cloud Run is **ephemeral, instance-local storage**. Events and benchmark results can disappear on idle shutdown, restart, or replacement; an instance cap of one does not make the filesystem durable. The bundled benchmark remains runnable after replacement. The local dashboard does not require Cloud Run or GitHub.
