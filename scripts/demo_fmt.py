"""Pretty-printers for scripts/demo.sh (reads JSON on stdin)."""
import json
import sys

mode = sys.argv[1]
d = json.load(sys.stdin)
if mode == "posture":
    print("score %s  open findings %s" % (d["score"], d["openFindingsBySeverity"]))
    for k, v in sorted(d["domains"].items()):
        print("  %-13s %5s  pass %d warn %d fail %d" % (k, v["score"], v["pass"], v["warn"], v["fail"]))
elif mode == "findings":
    for f in d["findings"]:
        print("  %-8s %-18s %-26s %s" % (f["severity"], f["controlId"], f["subjectName"], f["detail"][:80]))
elif mode == "incident":
    i = d["incidents"][0]
    sys.stderr.write("  %s %s deadline %s (%s min left)\n" % (i["id"], i["state"], i["notifyDeadline"], i["clock"]["remainingMinutes"]))
    print(i["id"])
elif mode == "ingested":
    lines = [l for x in d if x["kind"] == "metrics" for l in x["lines"]]
    events = sum(1 for x in d if x["kind"] == "event")
    print("  %d metric lines, %d events, e.g." % (len(lines), events))
    for l in [l for l in lines if l.startswith(("rmit.posture", "rmit.availability.unplanned"))][:5]:
        print("    " + l)
elif mode == "verify":
    print("  %d records, valid=%s" % (d["recordsChecked"], d["valid"]))
