"""Stand-in for the Telegram relay (the REAL controller runs next to it): receives the controller's events and
writes the exact Telegram text + buttons the relay would send, to /data/telegram.log. Nothing goes to Telegram."""
import re, sys, time
sys.path.insert(0, "/opt/sentinel")
from sentinel.common import JSONHandler, serve
from sentinel import telegram_relay as relay

LOG = "/data/telegram.log"


class H(JSONHandler):
    def do_POST(self):
        m = self.signed_json()
        if m is None:
            return
        self.send_json(202, {"accepted": True})
        try:
            txt = relay.render(m)
            b = relay.buttons_for(m)
        except Exception as e:
            txt, b = f"(render failed: {type(e).__name__}: {e})", None
        txt = re.sub(r"</?b>", "*", re.sub(r"</?code>", "`", re.sub(r"</?i>", "_", txt)))
        late = f"  [delivered {m['late_s']} s late]" if m.get("late_s") else ""
        with open(LOG, "a") as f:
            f.write(f"--- {time.strftime('%H:%M:%S')} {m.get('kind')}{late}\n{txt}\n")
            if b:
                f.write("   " + "   ".join(f"[ {x['text']} ]" for row in b for x in row) + "\n")


serve(H, "127.0.0.1", 9300).serve_forever()
