#include "config/max_allowed_rulesets.h"
#include <cassert>
#include <iostream>
int main() {
  assert(kDefaultMaxAllowedRulesets == 64);
  assert(maxAllowedRulesetsOverride(128, nullptr) == 128);
  assert(maxAllowedRulesetsOverride(0, nullptr) == 0);
  assert(maxAllowedRulesetsOverride(256, "64") == 64);
  assert(maxAllowedRulesetsOverride(1, "128") == 128);
  assert(maxAllowedRulesetsOverride(1, "4096") == 4096);
  for (const char *input : {"", "0", "-1", "+128", " 128", "128 ", "1.5", "junk", "128junk", "4097", "184467440737095516160"})
    assert(maxAllowedRulesetsOverride(0, input) == 64);
  std::cout << "ruleset environment parser: bounded overrides and absent-env precedence passed\n";
}
