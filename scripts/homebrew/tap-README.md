# Bongo Homebrew tap

Homebrew formulae for [Bongo](https://bongo-project.org).

```bash
brew install bongo-project/tap/bongo-import
```

`bongo-import` imports mail, contacts and calendars into a Bongo server. The
formula works on macOS and Linux, on Intel and ARM.

The binaries are not code-signed or notarized. Homebrew downloads them with
`curl`, so macOS does not quarantine them, and the formula checks each download
against a SHA-256 hash.

`Formula/bongo-import.rb` is generated from the `SHA256SUMS` file of a Bongo
release with `go run ./scripts/homebrew` in the main repository. Do not edit it
by hand; change the generator and run it again.
