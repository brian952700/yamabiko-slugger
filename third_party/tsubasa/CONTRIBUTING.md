# Contributing

Reports with numbers are as welcome as code: what you ran, on what, and what
came out. Several fixes in this project began as one.

For code:

- One change to a pull request. A change that needs a second one says so and
  leaves it for the next.
- A change that claims speed comes with the benchmark and the processor it ran
  on; one that fixes a fault comes with a test that fails without it.
- `go vet ./...` and `go test ./...` pass.
- A test listens on the loopback and nowhere else. On any other address the
  system's firewall asks whoever is at the screen whether to allow it, and
  asks again for every new test binary. `go run ./tools/bindcheck` names the
  tests that do.

## What you agree to by sending a change

The project is under the [PolyForm Noncommercial License 1.0.0](LICENSE), and
the author also gives separate licences for commercial use. So that a change
from outside can be part of both, by opening a pull request you state that:

1. the change is your own work, or you have the right to submit it; and
2. the author may use, change and distribute it under this project's licence
   and under any other terms, commercial licences included.

You keep the copyright of what you wrote. The pull request template asks you
to tick a box saying so.
