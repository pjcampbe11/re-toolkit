// Demo page script for the web-capture fixture. sendPageView() is the call site the
// trace should find for the POST to /api/v1/pageview.
const ANALYTICS = "/api/v1/pageview";

function sendPageView() {
  const payload = { visitor_id: localStorage.getItem("vid"), screen_width: screen.width, page: location.pathname };
  return fetch(ANALYTICS, { method: "POST", headers: { "Content-Type": "application/json", "X-Shop-Build": "demo" },
                            body: JSON.stringify(payload) });
}

window.addEventListener("load", sendPageView);
