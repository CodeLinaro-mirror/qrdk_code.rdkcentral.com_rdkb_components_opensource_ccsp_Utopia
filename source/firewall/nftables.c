#include <stdio.h>
#include <stdlib.h>
#include "nftables.h"

void nft_init()
{
    // Create a new table and default chains
    system("nft add table inet filter");
    system("nft add chain inet filter input { type filter hook input priority 0; }");
    system("nft add chain inet filter forward { type filter hook forward priority 0; }");
    system("nft add chain inet filter output { type filter hook output priority 0; }");
}

void nft_add_rule(const char *chain, const char *rule)
{
    char command[512];
    snprintf(command, sizeof(command), "nft add rule inet filter %s %s", chain, rule);
    system(command);
}

void nft_flush()
{
    system("nft flush table inet filter");
}

void nft_apply()
{
    // Save current ruleset to ensure persistence (if needed)
    system("nft list ruleset > /etc/nftables/ruleset.nft");

    // Optionally, apply rules by reloading from the saved file (useful for debugging)
    system("nft -f /etc/nftables/ruleset.nft");
}

