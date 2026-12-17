# Contributing

## Open an issue first

Please open an issue first and describe what you want to change and why. It avoids work on a change
that does not fit the project.

## Build and test

You need Go 1.22 or later. The only dependency outside the standard library is `gopkg.in/yaml.v3`,
and new dependencies are not accepted.

```sh
go build ./...
go test -race ./...
gofmt -l .      # must print nothing
go vet ./...    # must be clean
golangci-lint run
```


## Rules for changes

- Tests use loopback only. Nothing in the repository may contact a host you are not authorised to
  test.
- Defensive testing only: no exploit payloads.
- Never commit secrets. Target files hold environment variable names, not values.

## AI help

If you used AI tools to write any part of a change, disclose it in the pull request description and
say what they were used for. You remain responsible for reviewing and testing what you submit.
