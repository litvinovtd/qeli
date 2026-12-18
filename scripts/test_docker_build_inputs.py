"""Regression checks for legal resources needed at Docker compile time (issue 200)."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parent.parent


class DockerBuildInputTests(unittest.TestCase):
    def test_server_stylesheet_is_copied_before_compilation(self):
        recipe = (ROOT / "release/docker/Dockerfile").read_text(encoding="utf8")
        build = recipe.split(" AS build\n", 1)[1].split("# ---- runtime stage", 1)[0]
        css = "qeli/web-assets/fonts.css"
        source = (ROOT / "qeli/src/web/assets.rs").read_text(encoding="utf8")
        self.assertIn('include_str!("../../web-assets/fonts.css")', source)
        self.assertTrue((ROOT / css).is_file())
        copy = f"COPY {css} ./web-assets/fonts.css"
        self.assertIn(copy, build)
        self.assertLess(build.index(copy), build.index("cargo build --locked"))

    def test_embedded_licenses_are_copied_before_compilation(self):
        recipe = (ROOT / "release/docker/Dockerfile").read_text(encoding="utf8")
        build = recipe.split(" AS build\n", 1)[1].split("# ---- runtime stage", 1)[0]
        self.assertIn("COPY qeli/third-party-notices/rust ./third-party-notices/rust", build)
        self.assertLess(build.index("COPY qeli/third-party-notices/rust"),
                        build.index("cargo build --locked --release --features jemalloc,experimental-peer-control,experimental-peer-client --bin qeli"))

    def test_runtime_legal_resources_are_still_distributed(self):
        recipe = (ROOT / "release/docker/Dockerfile").read_text(encoding="utf8")
        runtime = recipe.split("# ---- runtime stage", 1)[1]
        self.assertIn("COPY qeli/third-party-notices/rust /usr/share/doc/qeli/licenses/rust", runtime)

    def test_shared_workflow_does_not_pin_the_recovery_release(self):
        workflow = (ROOT / ".github/workflows/docker-publish.yml").read_text(encoding="utf8")
        self.assertIn("ref: ${{ inputs.recover_085 && github.sha || github.ref }}", workflow)
        self.assertIn('git checkout --detach "$RELEASE_SOURCE"', workflow)
        self.assertIn("tags: ['v*']", workflow)
        self.assertNotIn("de477ecc2a4376d1f471d056d748f14f937d7956", workflow)
        self.assertNotIn("ghcr.io/litvinovtd/qeli:0.8.2", workflow)

    def test_platform_checks_use_child_manifests(self):
        workflow = (ROOT / ".github/workflows/docker-publish.yml").read_text(encoding="utf8")
        self.assertIn('platform_image="$IMAGE@$child"', workflow)
        self.assertIn('assert len(matches)==1', workflow)
        self.assertNotIn('--entrypoint /usr/local/bin/qeli "$IMAGE@$DIGEST"', workflow)

    def test_latest_is_promoted_only_after_checks_and_attestation(self):
        workflow = (ROOT / ".github/workflows/docker-publish.yml").read_text(encoding="utf8")
        self.assertIn("tags: ${{ steps.build_tag.outputs.tag }}", workflow)
        self.assertIn('tag=$IMAGE:sha-$(git rev-parse HEAD)', workflow)
        checks = workflow.index("name: Run exact published image on all three architectures")
        attest = workflow.index("- uses: actions/attest-build-provenance@")
        promote = workflow.index("name: Promote verified latest")
        self.assertLess(checks, attest)
        self.assertLess(attest, promote)
        promotion = workflow[promote:]
        self.assertIn("needs: publish", promotion)
        self.assertIn("needs.publish.result == 'success'", promotion)
        self.assertIn("attestations: read", promotion)
        self.assertIn("scripts/docker_latest.py", promotion)

    def test_verify_only_builds_and_smokes_without_publication(self):
        workflow = (ROOT / ".github/workflows/docker-publish.yml").read_text(encoding="utf8")
        verify = workflow.split("\n  verify:\n", 1)[1].split("\n  publish:\n", 1)[0]
        self.assertIn("github.event_name == 'workflow_dispatch' && inputs.verify_only", verify)
        self.assertIn("contents: read", verify)
        self.assertIn("file: release/docker/Dockerfile", verify)
        for platform in ("linux/amd64", "linux/arm64", "linux/arm/v7"):
            self.assertIn(f"platform: {platform}", verify)
        self.assertIn("push: false", verify)
        self.assertIn("load: true", verify)
        self.assertIn("docker run --pull=never", verify)
        self.assertNotIn("docker/login-action", verify)
        self.assertNotIn("packages: write", verify)
        for job in ("publish", "latest"):
            condition = workflow.split(f"\n  {job}:\n", 1)[1].split("\n    runs-on:", 1)[0]
            self.assertIn("!inputs.verify_only", condition)


if __name__ == "__main__":
    unittest.main()
