"""usage: sf.py pending|show ID|approve ID|reject ID|active|disable N|enable N|rollback N|call N JSON|forge TEXT"""
import sys, json
from skillforge import registry as R, forge
a = sys.argv[1:]; c = a[0] if a else "pending"
if c == "pending": out = R.pending()
elif c == "show": out = R.summary(a[1])
elif c == "approve": out = R.approve(a[1])
elif c == "reject": out = R.reject(a[1], " ".join(a[2:]))
elif c == "active": out = R.list_active()
elif c == "disable": out = R.disable(a[1])
elif c == "enable": out = R.enable(a[1])
elif c == "rollback": out = R.rollback(a[1])
elif c == "call": out = R.call(a[1], json.loads(a[2]))
elif c == "forge": out = forge.forge(" ".join(a[1:]))
else: raise SystemExit(__doc__)
print(json.dumps(out, indent=2, default=str))
