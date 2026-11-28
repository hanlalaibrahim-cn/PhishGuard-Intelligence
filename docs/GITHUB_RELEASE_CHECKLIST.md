# GitHub publication checklist — v1.5.1

## Repository identity

- Repository: `PhishGuard-Intelligence`
- Creator/maintainer: `CyberNomad (Hanlala Ibrahim)`
- Suggested description: `Local-first phishing, email and attachment investigation with a cross-platform CLI and web dashboard.`
- Default branch: `main`

## Before pushing

- [x] Keep the application source, CLI, dashboard, tests and operational documentation.
- [x] Exclude historical notebooks, presentation, CSV datasets and serialized model whose redistribution terms were not established.
- [x] Add MIT licence for project-authored material, with explicit third-party scope.
- [x] Add provenance, AI usage and third-party notices.
- [x] Add contribution, security, support and community guidance.
- [x] Add issue and pull-request templates.
- [x] Add CI for Python 3.10, 3.11 and 3.12.
- [x] Add Dependabot configuration for pip and GitHub Actions.
- [x] Add generated files, local databases, virtual environments and secrets to `.gitignore`.
- [ ] Run the test suite in the final extracted directory.
- [ ] Verify GitHub Actions on the remote repository.
- [ ] Review the staged file list before committing.
- [ ] Create the `v1.5.1` release/tag only after remote CI passes.

## Windows PowerShell first push

Extract the archive, then:

```powershell
cd .\PhishGuard-Intelligence

git init -b main
git add .
git status
```

Review `git status` carefully. Confirm there are no `.env` files, virtual environments, generated databases, private emails, incident evidence, credentials or unlicensed datasets staged.

Then commit and push to your own empty GitHub repository:

```powershell
git commit -m "Release PhishGuard Intelligence v1.5.1"
git remote add origin https://github.com/hanlalaibrahim-cn/PhishGuard-Intelligence.git
git push -u origin main
```

Use Git Credential Manager or a GitHub-approved authentication flow. Never place a personal access token in the remote URL or source files.

## Release after CI passes

```powershell
git tag -a v1.5.1 -m "PhishGuard Intelligence v1.5.1"
git push origin v1.5.1
```

Attach the source ZIP and checksum to the GitHub Release only after confirming the archive contains the intended files.
