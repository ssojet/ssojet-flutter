# Releasing

Releases are published to [pub.dev](https://pub.dev/packages/ssojet_flutter)
by `.github/workflows/release.yml` when a `v*` tag is pushed, using pub.dev
automated publishing (GitHub OIDC). No credentials are stored anywhere.

## One-time setup

pub.dev does not allow the very first version of a package to be published
from CI. The first release is manual:

1. **Publish 0.1.0 by hand.** As the publisher's admin (a verified publisher,
   for example `ssojet.com`, is recommended), from a clean checkout of `main`:

   ```sh
   flutter pub get
   dart pub publish
   ```

   Then on pub.dev, package Admin, transfer the package to the verified
   publisher if it was uploaded from a personal account.
2. **GitHub environment.** In this repository: Settings, Environments, New
   environment, name `pub-dev`. Optionally limit it to tags matching `v*`.
3. **Enable automated publishing.** On pub.dev, package `ssojet_flutter`,
   Admin, Automated publishing, "Enable publishing from GitHub Actions":

   | Field | Value |
   |---|---|
   | Repository | `ssojet/ssojet-flutter` |
   | Tag pattern | `v{{version}}` |
   | Require GitHub Actions environment | on, `pub-dev` |

## Releasing a version (from 0.1.1 on)

1. Set `version:` in `pubspec.yaml` and update `CHANGELOG.md`, in a pull
   request. Merge it to `main`.
2. Tag the merged commit on `main` and push the tag:

   ```sh
   git checkout main && git pull
   git tag v0.1.1 && git push origin v0.1.1
   ```

The workflow fails without publishing if the tag (minus the `v`) differs from
the pubspec version, or if analysis or tests fail. pub.dev accepts it only for
a tag push (not a manual run), and only when the tag matches `v{{version}}`.
For 0.1.0 itself, pushing the `v0.1.0` tag after the manual upload is still
useful to mark the release; the publish job will then fail because the version
already exists, which is expected.
