# Build from the exact engine image that will serve the gateway.
ARG ENGINE_IMAGE
FROM ${ENGINE_IMAGE}
# Requires a native engine with OMNISUB_MAX_ALLOWED_RULESETS support.
ENV OMNISUB_MAX_ALLOWED_RULESETS=64
COPY templates/*.ini /base/base/
RUN set -eu; pref=/base/pref.example.toml; \
    sed -i '/^\[emojis\]$/,/^\[/{s/^enabled = false$/enabled = true/;}' "$pref"; \
    for setting in 'enabled = true' 'add_emoji = false' 'remove_old_emoji = false'; do \
      sed -n '/^\[emojis\]$/,/^\[/p' "$pref" | grep -Fx "$setting"; \
    done; \
    test -s /base/snippets/emoji.toml; \
    sed 's/\[\]IP-CIDR6,/[]IP-CIDR,/g' /base/base/public-lan.ini > /base/base/public-lan-singbox.ini
