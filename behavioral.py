"""Behavioral bot analysis — mouse, typing, timing, scroll signals.

Client-side script (static/js/behavioral.js) collects signals and POSTs
to /__wsp/behavioral. Server stores a short-lived score in Redis and
fuses it into the main risk engine.
"""
from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any

log = logging.getLogger("wsp.behavioral")

# Thresholds (tunable)
MIN_MOUSE_MOVES = 5
MIN_KEY_EVENTS = 2
MIN_TIME_ON_PAGE_MS = 800
MAX_STRAIGHT_LINE_RATIO = 0.92   # bots often move in perfect lines
MIN_SCROLL_EVENTS = 0


@dataclass
class BehavioralResult:
    score: int = 0              # 0 = human-like, 100 = bot-like
    signals: list[str] = field(default_factory=list)
    human_likely: bool = True


def analyze_behavioral(payload: dict[str, Any]) -> BehavioralResult:
    """Score a behavioral payload collected from the browser."""
    r = BehavioralResult()
    signals = []

    mouse_moves = int(payload.get("mouse_moves") or 0)
    key_events = int(payload.get("key_events") or 0)
    time_ms = int(payload.get("time_on_page_ms") or 0)
    scroll_events = int(payload.get("scroll_events") or 0)
    straight_ratio = float(payload.get("straight_line_ratio") or 0)
    touch_events = int(payload.get("touch_events") or 0)
    webdriver = bool(payload.get("webdriver") or False)
    headless_ua = bool(payload.get("headless_ua") or False)
    plugins_len = int(payload.get("plugins_len") or -1)
    languages = payload.get("languages") or []

    # Hard bot signals
    if webdriver:
        signals.append("webdriver")
        r.score += 40
    if headless_ua:
        signals.append("headless-ua")
        r.score += 25
    if plugins_len == 0:
        signals.append("no-plugins")
        r.score += 10

    # Movement / interaction
    if mouse_moves < MIN_MOUSE_MOVES and touch_events == 0:
        signals.append("low-mouse")
        r.score += 20
    if key_events < MIN_KEY_EVENTS and mouse_moves < 3:
        signals.append("low-keyboard")
        r.score += 10
    if time_ms < MIN_TIME_ON_PAGE_MS:
        signals.append("too-fast")
        r.score += 15
    if straight_ratio > MAX_STRAIGHT_LINE_RATIO and mouse_moves > 10:
        signals.append("straight-line-mouse")
        r.score += 15
    if scroll_events == 0 and time_ms > 3000 and mouse_moves < 3:
        signals.append("no-scroll")
        r.score += 5

    # Language / locale anomalies
    if not languages:
        signals.append("no-languages")
        r.score += 5

    r.score = min(100, r.score)
    r.signals = signals
    r.human_likely = r.score < 40
    return r


BEHAVIORAL_JS = r"""
(function(){
  if (window.__wspBehavioral) return;
  window.__wspBehavioral = true;
  var s = {
    mouse_moves: 0, key_events: 0, scroll_events: 0, touch_events: 0,
    time_on_page_ms: 0, straight_line_ratio: 0,
    webdriver: !!(navigator.webdriver),
    headless_ua: /HeadlessChrome|PhantomJS|Electron/i.test(navigator.userAgent),
    plugins_len: navigator.plugins ? navigator.plugins.length : 0,
    languages: navigator.languages || [navigator.language]
  };
  var start = Date.now();
  var lastX=0, lastY=0, totalDist=0, straightDist=0, first=true;
  document.addEventListener('mousemove', function(e){
    s.mouse_moves++;
    if (!first) {
      var dx = e.clientX - lastX, dy = e.clientY - lastY;
      totalDist += Math.sqrt(dx*dx + dy*dy);
    } else {
      first = false;
    }
    lastX = e.clientX; lastY = e.clientY;
  }, {passive:true});
  document.addEventListener('keydown', function(){ s.key_events++; }, {passive:true});
  document.addEventListener('scroll', function(){ s.scroll_events++; }, {passive:true});
  document.addEventListener('touchstart', function(){ s.touch_events++; }, {passive:true});

  function send(){
    s.time_on_page_ms = Date.now() - start;
    if (totalDist > 0) {
      var eu = Math.sqrt(Math.pow(lastX,2)+Math.pow(lastY,2));
      s.straight_line_ratio = Math.min(1, eu / (totalDist || 1));
    }
    try {
      navigator.sendBeacon('/__wsp/behavioral', JSON.stringify(s));
    } catch(e) {
      fetch('/__wsp/behavioral', {method:'POST', body:JSON.stringify(s), headers:{'Content-Type':'application/json'}, keepalive:true});
    }
  }
  setTimeout(send, 1500);
  window.addEventListener('pagehide', send);
})();
"""
