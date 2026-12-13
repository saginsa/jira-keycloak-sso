#!/bin/sh
# Screenshot of a stand page as an anonymous visitor:  ./shot.sh http://localhost:18013/login.jsp out.png
CHROME="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
PROFILE=$(mktemp -d)
"$CHROME" --headless=new --disable-gpu --hide-scrollbars --window-size=1280,900 --virtual-time-budget=25000 \
  --host-resolver-rules="MAP kc.local 127.0.0.1" --user-data-dir="$PROFILE" --screenshot="$2" "$1" 2>/dev/null
rm -rf "$PROFILE"
