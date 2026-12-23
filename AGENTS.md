# AGENTS.md

After changing Go code, run both and fix anything new they report:

```bash
go fmt ./...
golangci-lint run
```

Keep this file to instructions. Put facts where they will be found in context: the code, `--help` text, or the README.
