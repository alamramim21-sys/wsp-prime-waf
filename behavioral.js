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
