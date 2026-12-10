"""Real Chromium acceptance, separate from unittest regression. Synthetic localhost only."""
import json
import os
import tempfile
import threading
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from playwright.sync_api import sync_playwright, expect
from rrca_utl.control_center import create_server
from rrca_utl.control_vault import EvidenceVault
from rrca_utl.control_evidence import public_hex,verify_report
from rrca_utl.witness_service import WitnessStore,WitnessClient,create_server as witness_server
from rrca_utl.witness_bridge import WitnessBridge
from rrca_utl.ir import sha256


def check(condition, message):
    """Assertions that remain active when Python runs with -O."""
    if not condition:
        raise AssertionError(message)

def main():
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        writer=Ed25519PrivateKey.generate()
        pub=public_hex(writer.public_key())
        vault=EvidenceVault(root/"vault.db",create=True)
        store=WitnessStore(root/"witness.db",key=Ed25519PrivateKey.generate(),archive_id="browser-lab",writer_key=pub,create=True)
        witness=witness_server(store,"a"*64)
        wt=threading.Thread(target=witness.serve_forever,daemon=True);wt.start()
        client=WitnessClient(witness.server_port,secret="a"*64,expected_key=store.pub,archive_id="browser-lab")
        bridge=WitnessBridge(vault,client,writer_key=writer)
        control=create_server(vault=vault,bridge=bridge)
        ct=threading.Thread(target=control.serve_forever,daemon=True);ct.start()
        errors=[]
        control.handle_error=lambda *args:errors.append("HTTP_HANDLER_ERROR")
        results=[]
        try:
            with sync_playwright() as p:
                profile=os.environ.get("RRCA_BROWSER_PROFILE","chromium-desktop")
                profiles={"chromium-desktop":("chromium",None),"firefox-desktop":("firefox",None),
                          "webkit-desktop":("webkit",None),"android-emulated":("chromium","Pixel 7"),
                          "iphone-emulated":("webkit","iPhone 13"),"ipad-emulated":("webkit","iPad Mini")}
                engine,device=profiles[profile]
                browser=getattr(p,engine).launch()
                options=dict(p.devices[device]) if device else {"viewport":{"width":1440,"height":1100}}
                context=browser.new_context(accept_downloads=True,**options)
                page=context.new_page()
                page.on("pageerror",lambda e:errors.append(str(e)))
                page.goto(f"http://127.0.0.1:{control.server_port}/")
                expect(page.get_by_role("heading",name="RRCA Enterprise Control Center")).to_be_visible()
                expect(page.locator("#key")).to_contain_text(pub)
                check(page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1"), "horizontal viewport overflow")
                expect(page.locator("#wlog")).to_contain_text("MATCHED")
                for case in ("baseline","unsuitable","missing","retirement","authority-denied","safety-block","replay","direct"):
                    page.locator("#scenario").select_option(case)
                    with page.expect_response(lambda r:r.url.endswith("/api/resource-observation")) as response:
                        page.locator("#observe").click()
                    obj=response.value.json()
                    check(response.value.status==200, obj)
                    check(verify_report(obj,expected_public_key=pub), "browser assertion at line 55")
                    expect(page.locator("#observe")).to_be_enabled(timeout=30000)
                    obs=obj["report"]["resource_observation"]
                    check(obj["report"]["status"]=="PASS", obj)
                    check(json.loads(page.locator("#before").inner_text())==obs["before"], "browser assertion at line 59")
                    check(json.loads(page.locator("#after").inner_text())==obs["after"], "browser assertion at line 60")
                    shown=json.loads(page.locator("#decision").inner_text())
                    check(shown["resource_changed"]==(case=="baseline"), "browser assertion at line 62")
                    check(shown["http_status"]==obs["http_status"], "browser assertion at line 63")
                    check(shown["acceptance"]=="PASS", "browser assertion at line 64")
                    check(shown["route"]==(obs["advisory"]["body"]["decision"]["route"] if obs["advisory"] else "NOT_EVALUATED"), "browser assertion at line 65")
                    check(vault.read(obj["report"]["run_id"])==obj, "browser assertion at line 66")
                    results.append({"case":case,"status":"PASS","run_id":obj["report"]["run_id"]})
                    print("BROWSER_RESOURCE_PASS",case,flush=True)
                with page.expect_download() as d:
                    page.locator("#download").click()
                download=d.value;download.save_as(root/"report.json")
                exported=json.loads((root/"report.json").read_text())
                check(verify_report(exported,expected_public_key=pub), "browser assertion at line 73")
                check(exported["report"]["resource_observation"]["scenario"]=="direct", "browser assertion at line 74")
                print("BROWSER_DOWNLOAD_SIGNATURE_PASS",flush=True)
                # Observe actual DOM mutations rather than assuming a log was shown.
                page.evaluate("""() => { window.seenProvisional=false;
                    new MutationObserver(()=>{if(document.querySelector('#log').textContent.includes('執行中（暫時日誌'))window.seenProvisional=true})
                    .observe(document.querySelector('#log'),{childList:true,subtree:true,characterData:true}); }""")
                card=page.locator("#cards article").filter(has=page.get_by_role("heading",name="程序中斷復原",exact=True))
                card.get_by_role("button",name="實際執行").click()
                expect(card.locator("strong")).to_contain_text("PASS",timeout=120000)
                check(page.evaluate("window.seenProvisional"), "no provisional log displayed")
                signed=json.loads(page.locator("#log").inner_text())
                check(verify_report(signed,expected_public_key=pub), "browser assertion at line 85")
                print("BROWSER_LIVE_LOG_PASS",flush=True)
                page.locator("#refresh").click()
                expect(page.locator("#historymsg")).to_contain_text("9 筆",timeout=30000)
                page.locator("#history button").first.click()
                expect(page.locator("#download")).to_be_enabled()
                page.locator("#wstatus").click()
                expect(page.locator("#wlog")).to_contain_text('"witness_count": 9',timeout=30000)
                head=store.latest()
                check(head["body"]["count"]==9, "browser assertion at line 94")
                check(head["body"]["items"][-1]["envelope_digest"]==sha256(signed), "browser assertion at line 95")
                check(bridge.reconcile()["status"]=="MATCHED", "browser assertion at line 96")
                check(not errors, errors)
                output=Path("browser-evidence");output.mkdir(exist_ok=True)
                page.screenshot(path=str(output/"control-center.png"),full_page=True)
                (output/"result.json").write_text(json.dumps({"status":"PASS","browser":engine,"profile":profile,"physical_device":False,"native_safari":False,"scenarios":results,
                    "download_verified":True,"provisional_log_observed":True,"witness_count":9,
                    "browser_errors":errors,"production_approved":False},indent=2))
                (output/"signed-report.json").write_text(json.dumps(signed,indent=2))
                (output/"writer-public-key.txt").write_text(pub)
                print("BROWSER_ACCEPTANCE_PASS",flush=True)
                context.close();browser.close()
        finally:
            control.shutdown();ct.join(5);control.server_close()
            witness.shutdown();wt.join(5);witness.server_close()

if __name__=="__main__":main()
