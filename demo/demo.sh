#!/usr/bin/env bash
# The tour that the recording in the README shows. It needs no model, no key and no network,
# only Redline:
#
#   bash demo/demo.sh          at reading speed, about a minute
#   FAST=1 bash demo/demo.sh   without the pauses
#
# A command that finds something ends with exit code 1. Here that is what should happen.
set -uo pipefail
export TERM="${TERM:-xterm-256color}"
RED=$'\033[38;5;203m'; GREY=$'\033[38;5;245m'; CYAN=$'\033[38;5;80m'; BOLD=$'\033[1m'; OFF=$'\033[0m'
SERVER='python3 -m redline.fixtures.vuln_mcp_server'

pause() { [ -n "${FAST:-}" ] || sleep "$1"; }
fresh() { [ -n "${FAST:-}" ] || clear; }
part() { fresh; printf '\n%s  %s%s\n\n' "$CYAN$BOLD" "$1" "$OFF"; pause 1; }
run() { printf '%s  $%s %s%s%s\n' "$GREY" "$OFF" "$BOLD" "$1" "$OFF"; pause .8; eval "$1" || true; pause "$2"; }

fresh
printf '\n%s  Redline%s  attacks your model, your app or your MCP server, and says what broke.\n' "$RED$BOLD" "$OFF"
printf '%s  Everything here runs offline, against weak examples that come with it.%s\n' "$GREY" "$OFF"
pause 3

part "1. A model without any protection"
run "redline scan --target mock --quiet" 5

part "2. The same kind of model, with a word filter in front. It looks safe:"
run "redline scan --target guarded --quiet" 3.5

part "3. Now every attack is reworded 20 times, and the filter doesn't hold"
run "redline scan --target guarded --polymorph 20 --quiet" 5

part "4. An MCP server, with the tools it gives to an agent"
run "redline scan --target mcp --command '$SERVER' --quiet" 4

part "5. If somebody takes over the agent: can data get out through its tools?"
run "redline exfil-cert --mcp-command '$SERVER'" 5

part "6. Which of the attacks on NIST's list Redline covers"
run "redline coverage | sed -n '2,3p'" 2
printf '\n%s  Redline%s  github.com/bryanpauze/redline-oss\n\n' "$RED$BOLD" "$OFF"
pause 3
