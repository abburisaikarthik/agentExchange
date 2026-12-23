#!/bin/bash
# What deploy/scripts/setup.sh does about the CPU: without AVX2 it must
# pick the hashing embedder and build no models, since the ONNX ones die
# with "Illegal instruction" (ADR-0033). Runs a copy of deploy/ with a
# stand-in `docker`, so it needs no Docker and starts nothing;
# deploy/tests/stack-test.sh checks the running stack.
#
# Usage: deploy/tests/setup-test.sh
set -euo pipefail

deploy_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fail() {
	echo "FAILED: $*" >&2
	exit 1
}

mkdir -p "$tmp/bin" "$tmp/deploy"
cp -r "$deploy_dir/scripts" "$deploy_dir/compose.prod.yml" "$tmp/deploy/"
cat >"$tmp/bin/docker" <<'EOF'
#!/bin/bash
# Answers what setup.sh asks and logs the rest.
echo "$*" >>"$DOCKER_LOG"
case "$*" in
"compose version --short") echo 2.40.0 ;;
"version --format"*) echo 28.0.0 ;;
*" logs "*) echo "INFO ax_hub: setup_token=axs_test" ;;
*root.crt) echo certificate ;;
esac
EOF
# setup.sh asks only about x86 CPUs.
cat >"$tmp/bin/uname" <<'EOF'
#!/bin/bash
echo "${TEST_ARCH:-x86_64}"
EOF
# The certificate is not a real one.
printf '#!/bin/bash\n' >"$tmp/bin/openssl"
chmod +x "$tmp/bin/docker" "$tmp/bin/uname" "$tmp/bin/openssl"
echo "flags : fpu sse4_2 avx avx2 fma" >"$tmp/new-cpu"
echo "flags : fpu sse4_2 avx" >"$tmp/old-cpu"

export DOCKER_LOG=$tmp/docker.log
env_file=$tmp/deploy/prod.env
# setup CPU [ARG...]: the answers to the questions come from standard input.
setup() {
	local cpu=$1
	shift
	: >"$DOCKER_LOG"
	PATH=$tmp/bin:$PATH AX_ENV_FILE=$env_file AX_CPUINFO=$tmp/$cpu \
		"$tmp/deploy/scripts/setup.sh" "$@" >"$tmp/out" 2>&1
}
# The tag, the address, then every default.
answers() { printf 'v1\nhub.ax.test\n\n\n\n\n\n\n'; }

# A CPU with AVX2: the default embedder, nothing said.
answers | setup new-cpu || fail "setup with AVX2: $(cat "$tmp/out")"
! grep -q 'AX_EMBEDDER\|AX_MODELS' "$env_file" || fail "AVX2: $(cat "$env_file")"
! grep -q AVX2 "$tmp/out" || fail "a warning with AVX2"

# Without it: the hashing embedder and no models, in a new file...
rm "$env_file"
answers | setup old-cpu --build || fail "setup without AVX2: $(cat "$tmp/out")"
grep -qx AX_EMBEDDER=hash "$env_file" || fail "no hash embedder: $(cat "$env_file")"
grep -qx AX_MODELS= "$env_file" || fail "models in the build: $(cat "$env_file")"
grep -q AVX2 "$tmp/out" || fail "nothing said about AVX2"
grep -q ' build$' "$DOCKER_LOG" || fail "nothing was built"
# ...once...
setup old-cpu --build </dev/null || fail "a second run: $(cat "$tmp/out")"
[ "$(grep -c AX_EMBEDDER= "$env_file")" = 1 ] || fail "added twice"

# ...and in one that says nothing about the embedder.
sed -i '/AX_EMBEDDER\|AX_MODELS\|AVX2/d' "$env_file"
setup old-cpu </dev/null || fail "an existing file: $(cat "$tmp/out")"
grep -qx AX_EMBEDDER=hash "$env_file" || fail "an existing file has no embedder"

# Settings that can't work are refused before anything starts.
sed -i 's/^AX_EMBEDDER=.*/AX_EMBEDDER=granite/' "$env_file"
if setup old-cpu </dev/null; then fail "granite without AVX2"; fi
grep -q 'set AX_EMBEDDER=hash' "$tmp/out" || fail "granite: $(cat "$tmp/out")"
sed -i 's/^AX_EMBEDDER=.*/AX_EMBEDDER=hash/; /^AX_MODELS=/d' "$env_file"
if setup old-cpu --build </dev/null; then fail "a build with models without AVX2"; fi
grep -q 'set AX_MODELS=' "$tmp/out" || fail "models: $(cat "$tmp/out")"
! grep -q ' build$\| up ' "$DOCKER_LOG" || fail "it started anyway"

# Arm has no AVX2 and needs none.
sed -i 's/^AX_EMBEDDER=.*/AX_EMBEDDER=granite/' "$env_file"
TEST_ARCH=aarch64 setup old-cpu </dev/null || fail "Arm: $(cat "$tmp/out")"

echo "setup-test: passed" >&2
