#ifndef MAX_ALLOWED_RULESETS_H_INCLUDED
#define MAX_ALLOWED_RULESETS_H_INCLUDED

#include <charconv>
#include <cstddef>
#include <string_view>

inline constexpr size_t kDefaultMaxAllowedRulesets = 64;
inline constexpr size_t kMaxEnvironmentRulesets = 4096;

// nullptr means absent: preserve explicit configuration, including its legacy
// zero/unlimited setting. A present but invalid override always fails bounded.
inline size_t maxAllowedRulesetsOverride(size_t configured, const char *input) {
  if (!input)
    return configured;
  const std::string_view text(input);
  if (text.empty())
    return kDefaultMaxAllowedRulesets;
  for (unsigned char character : text)
    if (character < '0' || character > '9')
      return kDefaultMaxAllowedRulesets;
  size_t value = 0;
  const auto [end, error] =
      std::from_chars(text.data(), text.data() + text.size(), value);
  if (error != std::errc() || end != text.data() + text.size() ||
      value == 0 || value > kMaxEnvironmentRulesets)
    return kDefaultMaxAllowedRulesets;
  return value;
}

#endif // MAX_ALLOWED_RULESETS_H_INCLUDED
