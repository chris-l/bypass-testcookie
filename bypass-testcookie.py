"""
Mitm addon to allow access to APIs that are on servers that use the testcookie-nginx-module

This addon generates the test cookie, and adds it to every request, along with other common headers used by web browsers
"""
from mitmproxy import ctx, http
from Crypto.Cipher import AES
import codecs
import json
import logging
import os
import re
import requests


class BypassTestCookie:
    cookie = ""

    def __init__(self):
        # Its important to use an User-Agent actually used by web browsers
        self.user_agent: str = os.getenv("USER_AGENT", "")

        if (self.user_agent == ""):
            try:
                res = requests.get("https://raw.githubusercontent.com/microlinkhq/top-user-agents/master/src/desktop.json")
                res.raise_for_status()
                user_agents = json.loads(res.text)
                self.user_agent: str = user_agents[0]
            except:
                self.user_agent: str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"

        logging.info(f"User-Agent: {self.user_agent}")

        if hasattr(ctx.options, "mode")\
                and len(ctx.options.mode) > 0 and "reverse:" in ctx.options.mode[0]:
            self.baseurl = ctx.options.mode[0].replace("reverse:", "")
        else:
            logging.error("Is required to use mitm in reverse proxy mode for this addon to work")
            ctx.master.shutdown()

    def load(self, loader):
        loader.add_option(
            name="use_method_override",
            typespec=bool,
            default=False,
            help="Convert requests that are not POST, HEAD, or GET into POST requests with the x-http-method-override header",
        )

    def response(self, flow: http.HTTPFlow):
        if flow.response and "Content-Type" in flow.response.headers and flow.response.headers["Content-Type"][:9] == "text/html":
            if flow.request.method.lower() == "head":
                if self.cookie:
                    return
                verify_html = requests.request("get", self.baseurl, verify = False, headers = flow.request.headers)
                text_content: str = verify_html.text
            else:
                text_content: str = flow.response.text

            hashes = re.findall(r'toNumbers."([a-f0-9]{32})"', text_content)
            cookie_name = re.findall(r'document.cookie="([^=]+)=', text_content)

            # The returned document contains the hashes for creating the cookie
            if len(hashes) == 3 and len(cookie_name) == 1:

                # Create the cookie
                cipher = AES.new(bytes.fromhex(hashes[0]), AES.MODE_CBC, iv = bytes.fromhex(hashes[1]))
                result = cipher.decrypt(bytes.fromhex(hashes[2]))
                self.cookie: str = cookie_name[0] + '=' + codecs.encode(result, 'hex').decode("ascii")
                logging.info(f"Cookie generated: {self.cookie}")

                # Repeat the request, but now with the cookie
                self.request(flow)
                html = requests.request(flow.request.method.lower(), flow.request.url, verify = False, headers = flow.request.headers)

                # Send the output as the response
                flow.response.content = html.content
                flow.response.status_code = html.status_code
                for key in html.headers:
                    flow.response.headers[key] = html.headers[key]

            # The returned document doesn't contain the hashes AND self.cookie doesn't exist
            elif self.cookie == "":
                err = "The hashes are not present. Is this url protected by testcookie-nginx-module?"
                logging.error(err)
                flow.response.status_code = 502
                flow.response.text = err
                ctx.master.shutdown()

    def request(self, flow: http.HTTPFlow):
        original_cookie = flow.request.headers.get("Cookie", "")
        # Cookie is the absolute vital header required for this to work
        if self.cookie:
            flow.request.headers["Cookie"] = f"{self.cookie}; {original_cookie}" if original_cookie else self.cookie

        # Set User Agent
        flow.request.headers["User-Agent"] = self.user_agent

        # Set these headers only if they are not already present. APIs are not supposed to use these anyway
        extra_headers = {
            "Accept-Language": "en-US,en;q=0.5",
            "DNT": "1",
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "none",
            "Sec-Fetch-User": "?1",
            "Cache-Control": "no-cache",
            "Referer": self.baseurl,
            "Origin": self.baseurl.rstrip("/"),
            "Upgrade-Insecure-Requests": "1"
        }

        for header, value in extra_headers.items():
            if header not in flow.request.headers:
                flow.request.headers[header] = value


        # Use x-http-method-override if it is an uncommon method
        if ctx.options.use_method_override and flow.request.method not in ["POST", "GET", "HEAD"]:
            flow.request.headers["x-http-method-override"] = flow.request.method
            flow.request.method = "POST"

addons = [BypassTestCookie()]
