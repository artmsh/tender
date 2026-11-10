#!/bin/zsh
# End-to-end smoke test: a local barge on a fixture tree, then the CLI, libtender through
# babashka, and a byte-for-byte check against the files on disk.
#   BARGE=path/to/barge FIXTURE=/path/to/tree scripts/smoke.sh      (port 20497 by default)
set -eu
cd "$(dirname "$0")/.."
BARGE=${BARGE:-$HOME/.cache/lathe-scratch/vitrine-barge-main/mac/bin/barge}
FIXTURE=${FIXTURE:-$HOME/.cache/lathe-scratch/vitrine-barge-main/vf}
PORT=${PORT:-20497}
URL=nfs://127.0.0.1:$PORT
STATE=$(mktemp -d)
[[ -x $BARGE ]] || { echo "no barge at $BARGE"; exit 1 }
[[ -d $FIXTURE ]] || { echo "no fixture at $FIXTURE"; exit 1 }

zig build
( cd $STATE && exec $BARGE $PORT $FIXTURE > barge.log 2>&1 ) &
BPID=$!
# CONT first, so that a check failing while barge is stopped cannot leave it stopped: a stopped process runs no signal handler until it is continued.
trap 'kill -CONT $BPID 2>/dev/null; kill $BPID 2>/dev/null; rm -rf $STATE' EXIT
sleep 1
head -1 $STATE/barge.log

fail=0
check() { if [[ "$2" == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: got '$2', want '$3'"; fail=1; fi }

# the tree on disk, for comparison
setopt extended_glob
disk_dirs=$(print -l $FIXTURE/**/*(/N) | wc -l | tr -d ' ')     # directories, hidden ones excluded, as walk skips them
disk_files=$(print -l $FIXTURE/**/*(.N) | wc -l | tr -d ' ')    # regular files not under or named with a leading dot
first_dir=$(ls $FIXTURE | head -1)
first_file=$(ls "$FIXTURE/$first_dir" | head -1)

echo "== CLI"
ls_out=$(./zig-out/bin/tender ls "$URL/" 2>/dev/null | wc -l | tr -d ' ')
check "ls root entry count" "$ls_out" "$(ls -A $FIXTURE | wc -l | tr -d ' ')"
walk=$(./zig-out/bin/tender walk "$URL/" 2>&1 >/dev/null | tail -1)
echo "     $walk"
check "walk file count" "$(echo $walk | awk '{print $1}')" "$disk_files"
check "walk directory count" "$(echo $walk | awk '{print $3}')" "$disk_dirs"
./zig-out/bin/tender cat "$URL/$first_dir/$first_file" 2>/dev/null > $STATE/cat.bin
check "cat bytes identical" "$(cmp -s $STATE/cat.bin "$FIXTURE/$first_dir/$first_file" && echo same)" "same"
stat_kind=$(./zig-out/bin/tender stat "$URL/$first_dir" 2>/dev/null | head -1)
check "stat kind" "$stat_kind" "kind dir"
missing=$(./zig-out/bin/tender cat "$URL/no/such/file" 2>&1 >/dev/null | tail -1)
check "missing file is NotFound" "$(echo $missing | grep -c 'NotFound (NFS4ERR 2 noent)')" "1"

echo "== babashka through libtender"
export TENDER_LIB=$PWD/zig-out/lib/libtender.dylib
bb_out=$(bb -e "
(require '[tender :as t])
(let [c (t/connect \"$URL/\")]
  (try
    (let [root  (t/root c)
          top   (t/list-dir c root)
          dir   (t/lookup c nil \"$first_dir\")
          b     (t/read-file c \"$first_dir/$first_file\")
          b2    (t/read-file c dir \"$first_file\")
          files (t/walk c)
          md5   (fn [^bytes x] (format \"%032x\" (BigInteger. 1 (.digest (java.security.MessageDigest/getInstance \"MD5\") x))))]
      (println (count top) (count files) (alength b) (= (seq b) (seq b2)) (md5 b) (nil? (t/read-file c \"no/such/file\")) (:slots c)))
    (finally (t/close! c))))")
echo "     $bb_out"
set -- ${=bb_out}
check "bb root entry count" "$1" "$(ls -A $FIXTURE | wc -l | tr -d ' ')"
check "bb walk file count" "$2" "$disk_files"
check "bb read-file size" "$3" "$(stat -f %z "$FIXTURE/$first_dir/$first_file")"
check "bb read by path == read by dir+name" "$4" "true"
check "bb md5 matches disk" "$5" "$(md5 -q "$FIXTURE/$first_dir/$first_file")"
check "bb missing file is nil" "$6" "true"
check "bb slots" "$7" "64"

echo "== a batch the server stops answering fails every directory"
# barge is stopped between the handles and the batch, so both READDIRs go unanswered and the batch times out as a whole;
# each directory must come back as an error, not as an empty listing.
stall_out=$(bb -e "
(require '[tender :as t] '[babashka.process :as p])
(let [c (t/connect \"$URL/\" {:timeout 1000 :owner \"smoke-stall\"})]
  (try
    (let [root (t/root c)
          dir  (t/lookup c nil \"$first_dir\")
          res  (try (p/shell \"kill -STOP $BPID\")
                    (t/list-dirs c [root dir])
                    (finally (p/shell \"kill -CONT $BPID\")))]
      (println (count res) (mapv #(if (instance? clojure.lang.ExceptionInfo %) (:rc (ex-data %)) :listed) res)))
    (finally (t/close! c))))")
echo "     $stall_out"
check "stalled list-dirs: every directory an error with rc -6" "$stall_out" "2 [-6 -6]"

echo "== server saw no OPEN"
check "OPEN count in barge log" "$(grep -c ' OPEN ' $STATE/barge.log || true)" "0"
[[ $fail == 0 ]] && echo "SMOKE OK" || { echo "SMOKE FAILED"; exit 1 }
