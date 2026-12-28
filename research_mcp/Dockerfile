FROM python:3.12-slim AS sqlite-build
# The distro SQLite predates the upstream WAL-reset fix. Build pinned official
# bytes; no compiler or downloaded source is copied into the runtime stage.
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
RUN python -c "import hashlib,io,pathlib,urllib.request,zipfile; raw=urllib.request.urlopen('https://www.sqlite.org/2026/sqlite-amalgamation-3550000.zip',timeout=60).read(8388609); assert len(raw)<=8388608; assert hashlib.sha3_256(raw).hexdigest()=='d1ae05ff834bde94ce8d795034d3727ea12fae09711b96703539ba580b824214'; z=zipfile.ZipFile(io.BytesIO(raw)); [pathlib.Path(name).write_bytes(z.read('sqlite-amalgamation-3550000/'+name)) for name in ('sqlite3.c','sqlite3.h')]; print('Verified official SQLite 3.55.0 source')"
RUN gcc -O2 -fPIC -shared -DSQLITE_THREADSAFE=1 \
    -Wl,-soname,libsqlite3.so.0 -o libsqlite3.so.0 sqlite3.c -ldl -lm -lpthread

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY --from=sqlite-build /build/libsqlite3.so.0 /opt/injecticide-sqlite/lib/libsqlite3.so.0
ENV LD_LIBRARY_PATH=/opt/injecticide-sqlite/lib
RUN python -c "import sqlite3; assert sqlite3.sqlite_version_info == (3,55,0), sqlite3.sqlite_version"
WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt \
    && groupadd --gid 10001 research \
    && useradd --uid 10001 --gid 10001 --no-create-home research \
    && mkdir /data /outbox /signals /research-inbox && chown research:research /data /outbox /signals /research-inbox
COPY . /app/research_mcp
USER 10001:10001
EXPOSE 8200
CMD ["python", "-m", "research_mcp.server"]
