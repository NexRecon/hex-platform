FROM opencti/platform:6.2.18
COPY opencti-custom/patch-front.cjs /tmp/osint-patch-front.cjs
COPY opencti-custom/geography.js /opt/opencti/public/static/osint-geography.js
COPY opencti-custom/geography.css /opt/opencti/public/static/osint-geography.css
COPY opencti-custom/countries.json /opt/opencti/public/static/osint-countries.json
RUN node /tmp/osint-patch-front.cjs
