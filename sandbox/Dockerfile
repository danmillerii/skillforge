# SkillForge sandbox image.
# Hardened, unprivileged base for running LLM-authored skill code.
#
# Build: docker build -t skillforge-sandbox:1 sandbox/
FROM python:3.12-slim

# 1. Remove pip entirely (auto-install is the #1 finding we are closing).
#    slim ships pip under site-packages/pip plus console scripts; removing the
#    module makes `python -m pip` fail too.  Also drop ensurepip so a skill
#    cannot bootstrap pip back.
RUN set -eux; \
    pip uninstall -y pip setuptools wheel || true; \
    rm -f /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.12; \
    rm -rf /usr/local/lib/python3.12/site-packages/pip \
           /usr/local/lib/python3.12/site-packages/pip-*.dist-info \
           /usr/local/lib/python3.12/ensurepip; \
    # No compilers / network tools expected in slim; assert & strip anyway.
    rm -f /usr/bin/gcc /usr/bin/cc /usr/bin/g++ /usr/bin/curl /usr/bin/wget \
          /usr/bin/nc /usr/bin/ncat /bin/nc 2>/dev/null || true; \
    python -c 'import sys; sys.exit(1 if __import__("importlib.util").util.find_spec("pip") else 0)'

# 2. Dedicated unprivileged, non-login user (uid/gid 10001).
RUN set -eux; \
    groupadd -g 10001 sandbox; \
    useradd -u 10001 -g 10001 -M -N -s /usr/sbin/nologin sandbox

# 3. Entrypoint.
COPY run.py /sandbox/run.py
RUN chmod 0555 /sandbox/run.py

USER 10001:10001
WORKDIR /sandbox
ENTRYPOINT ["/sandbox/run.py"]
