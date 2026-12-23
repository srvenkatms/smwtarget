"""Reproducible local image build and approval-gated private-registry publication."""
import argparse
import json
import os

from lifecycle import ROOT, SUBSCRIPTION, context, preparation_gates, load_manifest, outputs, run


def publish_hmi_runtime(registry, source_sha, *, tag_prefix="hmi", image="target-runtime:build"):
    import re
    from verify import private_endpoint
    if not re.fullmatch(r"[a-f0-9]{40}", source_sha):
        raise ValueError("HMI image publication requires an immutable source commit")
    if tag_prefix not in ("hmi", "evidence"):
        raise ValueError("Only reviewed HMI or evidence runtime publication is supported")
    if image != "target-runtime:build" and not re.fullmatch(r"sha256:[a-f0-9]{64}", image):
        raise ValueError("Only the tested runtime tag or an immutable verified image ID may publish")
    private_endpoint("https://" + registry)
    context()
    original = run(["docker", "image", "inspect", "--format", "{{.Id}}", image]).strip()
    target = f"{registry}/target-runtime:{tag_prefix}-{source_sha}"
    try:
        run(["az", "acr", "login", "--name", registry.split(".")[0], "--subscription", SUBSCRIPTION],
            capture=False, env={**os.environ, "AZURE_ACR_AUDIENCE_RESOURCE": "https://management.core.windows.net/"})
        run(["docker", "tag", image, target])
        run(["docker", "push", target], capture=False)
        candidates = json.loads(run(["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", target]))
        matches = [digest for digest in candidates if digest.startswith(f"{registry}/target-runtime@sha256:")]
        if len(matches) != 1 or run(["docker", "image", "inspect", "--format", "{{.Id}}", target]).strip() != original:
            raise RuntimeError("Published HMI image is not the exact tested archive image")
        return matches[0]
    finally:
        run(["docker", "logout", registry])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["build", "publish", "export"])
    parser.add_argument("--manifest")
    parser.add_argument("--archive", help="Explicit path for an independent docker-save archive")
    args = parser.parse_args()
    images = {"runtime": "target-runtime:build", "openplc": "target-openplc:build"}
    if args.action == "build":
        run(["docker", "build", "-t", images["runtime"], "-f", str(ROOT / "site" / "Dockerfile"), str(ROOT)], capture=False)
        run(["docker", "build", "-t", images["openplc"], str(ROOT / "site" / "openplc")], capture=False)
    elif args.action == "export":
        if not args.archive:
            parser.error("--archive is required")
        run(["docker", "image", "save", "--output", args.archive, *images.values()], capture=False)
        print("Image archive written. Move it outside the managed environment and verify a restore before destruction.")
    else:
        if not args.manifest:
            parser.error("--manifest is required")
        preparation_gates(load_manifest(args.manifest))
        context()
        registry = outputs()["foundation"]["registry"]
        # Match azure/login's exact public-cloud ARM scope, not its resource
        # manager URL alias: MSAL caches tokens by scope.
        run(["az", "acr", "login", "--name", registry.split(".")[0], "--subscription", SUBSCRIPTION],
            capture=False, env={**os.environ, "AZURE_ACR_AUDIENCE_RESOURCE": "https://management.core.windows.net/"})
        digests = {}
        for kind, image in images.items():
            target = f"{registry}/target-{kind}:reviewed"
            run(["docker", "tag", image, target])
            run(["docker", "push", target], capture=False)
            candidates = json.loads(run(["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", target]))
            matching = [digest for digest in candidates if digest.startswith(f"{registry}/target-{kind}@sha256:")]
            if len(matching) != 1:
                raise RuntimeError("Cannot establish a unique published digest")
            digests["runtimeImage" if kind == "runtime" else "openplcImage"] = matching[0]
        local = ROOT / ".local"
        local.mkdir(exist_ok=True)
        (local / "images.json").write_text(json.dumps(digests, indent=2))
        print(json.dumps(digests, indent=2))


if __name__ == "__main__":
    main()
