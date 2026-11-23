"""Reproducible local image build and approval-gated private-registry publication."""
import argparse
import json
import os

from lifecycle import ROOT, SUBSCRIPTION, context, preparation_gates, load_manifest, outputs, run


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
        # Reuse the ARM token already acquired by azure/login. A fresh audience
        # exchange can outlive the short-lived GitHub federation assertion.
        run(["az", "acr", "login", "--name", registry.split(".")[0], "--subscription", SUBSCRIPTION],
            capture=False, env={**os.environ, "AZURE_ACR_AUDIENCE_RESOURCE": "https://management.azure.com/"})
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
