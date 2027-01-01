# One image for every container: ROLE in docker-compose.yml picks the site. The libraries are the files their makers
# publish, pinned by version and checksum, each with its licence beside it. Nothing is built.
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS libraries
ADD --checksum=sha256:d8d4a82f76857a70f9809e1576af76220586d07e68da3f9245dfba3abc426f20 https://registry.npmjs.org/vue/-/vue-3.5.49.tgz /npm/vue.tgz
ADD --checksum=sha256:093fee5133cf82e75d25940d86f58a4e3f194b74262205ff5c1926aed53339c4 https://registry.npmjs.org/vue-router/-/vue-router-4.5.1.tgz /npm/router.tgz
ADD --checksum=sha256:0e2409ab9f386aadde84a32cab6508663e2f3c384df5f8387d7da6404f53a002 https://registry.npmjs.org/dompurify/-/dompurify-3.5.3.tgz /npm/purify.tgz
ADD --checksum=sha256:8d9bed01a672e7eaf387942d781ad47c6a43089a30a0306060f9fd5ac7870347 https://registry.npmjs.org/react/-/react-18.3.1.tgz /npm/react.tgz
ADD --checksum=sha256:031d4427a99f2f3f6cac18bbbf308594a67e4f47d10f4896fdec446505b040e0 https://registry.npmjs.org/react-dom/-/react-dom-18.3.1.tgz /npm/react-dom.tgz
ADD --checksum=sha256:c853998f066af7bbb85349333faf4afd36ace1fb727ca72cc3c2d0657831529a https://registry.npmjs.org/@remix-run/router/-/router-1.23.0.tgz /npm/remix-router.tgz
ADD --checksum=sha256:f6dfe227a19162d988800def73557053f6c9c2d04f9c2c7e34952e7b72daa494 https://registry.npmjs.org/react-router/-/react-router-6.30.1.tgz /npm/react-router.tgz
ADD --checksum=sha256:77c7c0719c98e1560c11bdbe491a87ac7bdd7ad539f13294fdd825b9f2e428bb https://registry.npmjs.org/react-router-dom/-/react-router-dom-6.30.1.tgz /npm/react-router-dom.tgz
RUN python - <<'PY'
import pathlib, tarfile
FILES = {"vue": "dist/vue.global.prod.js", "router": "dist/vue-router.global.prod.js", "purify": "dist/purify.min.js",
         "react": "umd/react.production.min.js", "react-dom": "umd/react-dom.production.min.js", "remix-router": "dist/router.umd.min.js",
         "react-router": "dist/umd/react-router.production.min.js", "react-router-dom": "dist/umd/react-router-dom.production.min.js"}
out = pathlib.Path("/libraries")
out.mkdir()
for name, file in FILES.items():
    with tarfile.open(f"/npm/{name}.tgz") as package:
        (out / f"{name}.js").write_bytes(package.extractfile(f"package/{file}").read())
        for member in package.getmembers():
            if member.name.startswith("package/LICENSE") and member.isfile():
                (out / f"{name}.{member.name[8:]}").write_bytes(package.extractfile(member).read())
PY

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
COPY --from=libraries /libraries /srv/libraries
COPY labctl /usr/local/bin/
COPY srv/ /srv/
USER 10001:10001
WORKDIR /srv
ENV PYTHONDONTWRITEBYTECODE=1
CMD ["python", "-u", "/srv/main.py"]
