# Contributing

Install the development dependencies using the PowerShell commands in the [README](README.md). Add synthetic fixtures for newly covered detections and closely related benign text. Keep scanner findings free of matched values and use original character offsets. Document public API changes and policy changes alongside their tests.

## Branch workflow

Create a short-lived `feat/`, `fix/`, or `docs/` branch from current `main`. Keep each pull request focused on its milestone or fix. Use these PowerShell commands to start a feature branch and run the tests.

```powershell
git switch main
git pull --ff-only
git switch -c feat/your-feature
.\.venv\Scripts\python.exe -m pytest
```

After committing the tested changes, push the branch and open a pull request against `main`. Include the verification results and any SDK behavior changes. Merge after review and keep `main` on the verified baseline until then.
