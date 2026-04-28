"""
Mitm addon to allow access to APIs that are on servers that use the testcookie-nginx-module

This addon generates the test cookie, and adds it to every request, along with other common headers used by web browsers
"""
from mitmproxy import ctx, http
from Crypto.Cipher import AES
import codecs
import logging
import os
import re
import requests


class BypassTestCookie:
    cookie = ""

    def __init__(self):
        # Its important to use an User-Agent actually used by web browsers
        self.user_agent: str = os.environ["USER_AGENT"] if "USER_AGENT" in os.environ\
                else "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"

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
        if flow.response and "Content-Type" in flow.response.headers and flow.response.headers["Content-Type"] == "text/html":
            if flow.request.method.lower() == "head":
                verify_html = requests.request("get", self.baseurl, verify = False, headers = flow.request.headers)
                text_content: str = verify_html.text
            else:
                text_content: str = flow.response.text

            hashes = re.findall(r'toNumbers."([a-f0-9]{32})"', text_content)
            cookie_name = re.findall(r'document.cookie="([^=]+)=', text_content)

            if len(hashes) == 3 and len(cookie_name) == 1:
                cipher = AES.new(bytes.fromhex(hashes[0]), AES.MODE_CBC, iv = bytes.fromhex(hashes[1]))
                result = cipher.decrypt(bytes.fromhex(hashes[2]))
                self.cookie: str = cookie_name[0] + '=' + codecs.getencoder('hex_codec')(result)[0].decode("ascii")
                logging.info("Cookie generated: " + self.cookie)
                flow.request.headers["Cookie"] = self.cookie + (
                        "; " + self.originalCookie if self.originalCookie != "" else ""
                    )
                html = requests.request(flow.request.method.lower(), flow.request.url, verify = False, headers = flow.request.headers)
                flow.response.content = html.content
                flow.response.status_code = html.status_code
                for key in html.headers:
                    flow.response.headers[key] = html.headers[key]
            elif self.cookie == "":
                err = "The hashes are not present. Is this url protected by testcookie-nginx-module?"
                logging.error(err)
                flow.response.status_code = 502
                flow.response.text = err
                ctx.master.shutdown()

    def request(self, flow: http.HTTPFlow):
        self.originalCookie = flow.request.headers["Cookie"] if "Cookie" in flow.request.headers else ""
        # Cookie is the absolute vital header required for this to work
        flow.request.headers["Cookie"] = self.cookie + (
                "; " + self.originalCookie if self.originalCookie != "" else ""
            )

        # Set User Agent
        flow.request.headers["User-Agent"] = self.user_agent

        # Set the Referer to the baseurl, so it looks more natural
        flow.request.headers["Referer"] = self.baseurl

        # Set these headers only if they are not already present. APIs are not supposed to use these anyway
        if "Accept-Language" not in flow.request.headers:
            flow.request.headers["Accept-Language"] = "en-US,en;q=0.5"
        if "DNT" not in flow.request.headers:
            flow.request.headers["DNT"] = "1"
        if "Sec-Fetch-Dest" not in flow.request.headers:
            flow.request.headers["Sec-Fetch-Dest"] = "document"
        if "Sec-Fetch-Mode" not in flow.request.headers:
            flow.request.headers["Sec-Fetch-Mode"] = "navigate"
        if "Sec-Fetch-Site" not in flow.request.headers:
            flow.request.headers["Sec-Fetch-Site"] = "none"
        if "Sec-Fetch-User" not in flow.request.headers:
            flow.request.headers["Sec-Fetch-User"] = "?1"
        if "Cache-Control" not in flow.request.headers:
            flow.request.headers["Cache-Control"] = "no-cache"
        if "Origin" not in flow.request.headers:
            flow.request.headers["Origin"] = self.baseurl.rstrip("/")
        if "Upgrade-Insecure-Requests" not in flow.request.headers:
            flow.request.headers["Upgrade-Insecure-Requests"] = "1"


        # Use x-http-method-override if it is an uncommon method
        if ctx.options.use_method_override and flow.request.method not in ["POST", "GET", "HEAD"]:
            flow.request.headers["x-http-method-override"] = flow.request.method
            flow.request.method = "POST"

addons = [BypassTestCookie()]
