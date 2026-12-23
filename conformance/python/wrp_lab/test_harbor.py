from contextlib import ExitStack
from pathlib import Path
import sys
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from urllib.request import urlopen
from urllib.error import HTTPError
from .harbor import init, rpc, snapshot


def run():
    with TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp) / "test"
        port = 18941
        init(root, port)
        base = [sys.executable, "-B", "-m", "wrp_lab.harbor", "--root", str(root)]

        def start(role):
            p = subprocess.Popen(base + [role])
            stack.callback(p.wait, 5)
            stack.callback(p.terminate)
            return p

        nodes = [start(role) for role in "cdab"]
        deadline = monotonic() + 10
        while True:
            try:
                snapshot(root, "a")
                rpc(root, "b", dict(action="Sync", cursor=0), "d")
                urlopen(f"http://127.0.0.1:{port}/state", timeout=2).close()
                with urlopen(f"http://127.0.0.1:{port}/orbit/", timeout=2) as response:
                    orbit_page = response.read().decode("utf8")
                    if "雾岬轨道城" not in orbit_page or "/orbit/scene.js" not in orbit_page:
                        raise AssertionError("3D world page unavailable")
                    if "default-src 'none'" not in response.headers.get("Content-Security-Policy", ""):
                        raise AssertionError("3D page security policy missing")
                with urlopen(f"http://127.0.0.1:{port}/orbit/scene.js", timeout=2) as response:
                    if "WebGLRenderer" not in response.read().decode("utf8"):
                        raise AssertionError("3D scene module unavailable")
                try:
                    urlopen(f"http://127.0.0.1:{port}/orbit/not-an-asset.js", timeout=2)
                    raise AssertionError("unlisted scene asset was served")
                except HTTPError as error:
                    if error.code != 404:
                        raise
                break
            except OSError:
                if monotonic() > deadline:
                    raise
                sleep(0.1)

        def move():
            subprocess.run(base + ["move", "--source", "c", "--epoch", "1"], check=True)
            command = dict(action="Publish", op="old", version=17)
            if rpc(root, "b", command, "c")["status"] != "FENCED":
                raise AssertionError("old writer can still publish")
            s = snapshot(root, "b")
            if s["writer"] != "d" or s["pending"]["actor"] != "a" or s["head"] != 2:
                raise AssertionError(s)
            print("Old writer fenced, reservation preserved")

        if "--browser" in sys.argv:
            from playwright.sync_api import sync_playwright
            pw = stack.enter_context(sync_playwright())
            app = pw.chromium.launch(executable_path=r"C:\Program Files\Google\Chrome\Application\chrome.exe")
            stack.callback(app.close)
            pages = []
            errors = []
            for i, width in enumerate([1080, 375]):
                page = app.new_page(viewport={"width": width, "height":850})
                page.on("pageerror", lambda err: errors.append(str(err)))
                page.set_default_timeout(7500)
                page.goto(f"http://127.0.0.1:{port+i}/")
                page.wait_for_selector("#primary:enabled")
                if page.evaluate("document.body.scrollWidth>innerWidth"):
                    raise AssertionError("overflow")
                pages.append(page)
            a, b = pages
            a.locator("#primary").click()
            b.get_by_text("名额已占用", exact=True).wait_for()
            move()
            a.get_by_text("写入 D · 任期 2", exact=True).wait_for()
            a.get_by_text("完成模拟", exact=True).click()
            a.get_by_text("采用结果", exact=True).click()
            b.get_by_text("航线已确认", exact=True).wait_for()
            if errors:
                raise AssertionError(errors)
            print("Both browsers synced")
        else:
            from .wire import digest
            cmd = dict(action="Start",op="first",version=17)
            receipt = rpc(root, "a", cmd)
            move()
            if rpc(root, "a", cmd) != receipt:
                raise AssertionError("lost original receipt")
            task = receipt["task"]
            rpc(root,"a",dict(action="Finish",op="done",task=task,result=digest(["trial",task,17])))
            rpc(root,"a",dict(action="Adopt",op="accept",task=task))
        state = snapshot(root,"b")
        if state["head"] != 4 or state["spent"] != 3 or state["events"][0]["status"] != "ADOPTED":
            raise AssertionError(state)
        print("PASS: 4 events, 3 credits, adopted under D")
        for node in nodes:
            node.terminate()
            node.wait(5)
        for role in "cdab":
            start(role)
        deadline = monotonic() + 10
        while True:
            try:
                restored = snapshot(root, "a")
                urlopen(f"http://127.0.0.1:{port+1}/state", timeout=2).close()
                break
            except OSError:
                if monotonic() > deadline:
                    raise
                sleep(0.1)
        for field in ("writer", "epoch", "tasks", "events", "spent", "head"):
            if restored[field] != state[field]:
                raise AssertionError(field)
        print("PASS: full process restart, all four events recovered")


if __name__ == "__main__":
    run()
