import sys, json
from skillforge import forge
q = forge.forge(" ".join(sys.argv[1:]))
r = json.load(open(forge.QUARANTINE + "/" + q + "/report.json"))
print(q, r["tests_passed"], "/", r["tests_total"], "attempts", r["attempts"])
