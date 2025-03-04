#ifndef NFTABLES_H
#define NFTABLES_H

void nft_init();
void nft_add_rule(const char *chain, const char *rule);
void nft_flush();
void nft_apply();

#endif // NFTABLES_H

