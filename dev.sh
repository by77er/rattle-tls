#!/bin/bash
# Trials of crates, side by side: ./dev.sh tls:rattle_tls experiments/chacha:chacha20
# Output goes to /tmp/tls-NAME.out. `bazel build` of a library is the verdict, not this.
export PATH=$HOME/.local/bin:$PATH
cd "$(dirname "$0")"
bazel build --noshow_progress --ui_event_filters=-info $(for c in "$@"; do echo "//$c.dev"; done) 2>&1 | tail -20
export BUILD_WORKSPACE_DIRECTORY=$PWD BUILD_WORKING_DIRECTORY=$PWD
for c in "$@"; do
    n=${c#*:}; ( bash -c "cd bazel-bin/${c%:*}/$n.dev.runfiles/_main && exec timeout ${T:-110} $PWD/bazel-bin/${c%:*}/$n.dev" 2>&1 | awk '!seen[$0]++' > /tmp/tls-$n.out; echo "done $n" ) &
done
wait
