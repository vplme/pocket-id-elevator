# Requesting access from a terminal

Install the client on your workstation with `cargo install --locked --path . --bin elevate`. The client needs only the public elevator origin and your browser.

```sh
export ELEVATOR_URL=https://elevator.example.org
elevate 30m "Rotate client secret"
elevate --role library 3h "Update catalog"
```

The CLI opens a draft for review in your default browser. Complete authentication and any approvals there. A successful command means the browser opened. It does not confirm access. To print a link instead, place `--print-url` before the other arguments.

Browser handoff requires JavaScript and session storage. Never include secrets in a reason. It can appear in shell history, printed links and the audit log.
