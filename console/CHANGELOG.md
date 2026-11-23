# Console changelog

## Unreleased

### Changed

- **Wire: `/api/factory` K4a field named after one deployment's builder is now `builder`.** The weekly K4a share
  (`week.weeks[].k4a`) names its count of sends with the builder at either end `builder`.
  The console server and its web client ship together, so an old page against a new
  server (or the reverse) is not a supported pairing. Any other reader of this route must
  rename the field.
- **The builder K4a and K4b count is configurable.** `serve --builder <name>` names it.
  The default is the neutral `builder`, so a deployment that counts its own builder must
  pass the flag. The K4b reason text for a send with no message id now reads
  "key 11 null on a send to the builder".
- Example and test identities are neutral placeholders throughout. Protocol roles
  (`orchestrator`, `lead`) keep their names.
