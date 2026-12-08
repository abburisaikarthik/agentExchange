# ADR-0036: Signed releases on tags, pulled by servers

Status: Accepted (2026-12-08). Refines ADR-0021's "CI deploys on a tag".

## Context
ADR-0021 planned for CI to deploy on a tag. ADR-0033 then put production on servers their operators already have, some on office or home networks that CI can't reach. Pushing from CI would mean:
- giving GitHub an SSH key or a deploy agent for each server;
- opening those servers to it.

That widens what a compromised workflow or repository could reach. Servers also need a way to know the images they run are the ones this repository built. The threat model's supply-chain row promised signed release binaries and SBOMs that didn't exist yet.

## Decision
- **A tag publishes; servers pull.** Pushing a tag `vX.Y.Z` runs `.github/workflows/release.yml`. The tag must match the workspace version (`[workspace.package] version`), so the CLI's `--version`, the image labels, and the release agree. The workflow publishes:
  - **Images:** the hub and database images, pushed to GHCR (`ghcr.io/abburisaikarthik/agentexchange-hub` and `-db`, tag `vX.Y.Z`, linux/amd64). Each has an SPDX SBOM and SLSA provenance attached by BuildKit. Each digest is signed with cosign, keyless: the signature's certificate names this repository's release workflow at that tag, issued by GitHub's OIDC provider. The job verifies its own signatures.
  - **The `ax` CLI** for Linux (x86_64 and aarch64, built on Ubuntu 22.04 for an older glibc), macOS (Apple silicon, and x86_64 cross-built), and Windows (x86_64). Each archive has a Sigstore bundle (`cosign sign-blob`). Every native build is smoke-tested with `--version`.
  - **A GitHub release** with the archives, their bundles, `SHA256SUMS` (signed the same way), an SPDX SBOM of the source's dependencies, and the image digests.
- **`deploy/scripts/update.sh` is the pull-and-restart path.** On the server it:
  - refuses a checkout with local changes;
  - fetches and checks that the tag exists;
  - takes an incremental backup;
  - checks out the tag, whose `deploy/` files belong to that release, and sets `AX_VERSION`;
  - verifies both images' signatures against exactly that workflow identity, when cosign is installed;
  - creates any new secrets, pulls, and restarts (the `migrate` service runs first, ADR-0035);
  - runs the smoke test.

  On failure it prints how to go back. `--build` builds the tagged release on the server instead of pulling. `--branch NAME` rebuilds from a branch's head (`AX_VERSION=local`), for servers that track a branch before the first release.
- **No CI access to servers.** Nothing in GitHub holds a server credential. An operator who wants unattended upgrades can run `update.sh` from a timer, since the signature check stops images that this workflow didn't sign.

## Consequences
- **One-time setup.** The GHCR packages are private when first pushed. The repository owner makes them public once (package settings), or servers log in to GHCR with a read-only token.
- **A compromised workflow can still sign.** The signature proves where an image was built, not that the code is good. Branch protection on tags and review of `release.yml` changes remain the control. Since the identity is pinned to `release.yml` at a tag, an image from any other workflow, branch, or repository fails verification.
- **arm64 servers.** Images are linux/amd64 only for now. Building the hub (Rust and two embedding models) under emulation takes too long. arm64 servers use `update.sh --build`.
- **Supply-chain row now true.** The threat model's promise of signed release binaries and SBOMs is now kept.
