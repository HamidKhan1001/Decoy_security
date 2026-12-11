# Run Decoy inside a container so the untrusted pages it opens never touch your own files or home network.
#   docker compose up --build      then open http://127.0.0.1:4177
FROM mcr.microsoft.com/playwright:v1.57.0-noble
WORKDIR /srv/decoy
COPY app/package.json app/package-lock.json app/
RUN cd app && npm ci --omit=dev
COPY app app
COPY extension extension
RUN mkdir -p /srv/decoy/data && chown -R pwuser:pwuser /srv/decoy/data
USER pwuser
ENV HOST=0.0.0.0 PORT=4177 DECOY_DATA=/srv/decoy/data NODE_ENV=production
WORKDIR /srv/decoy/app
EXPOSE 4177
HEALTHCHECK --interval=15s --timeout=3s CMD node -e "fetch('http://127.0.0.1:4177/api/ping').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "server.js"]
