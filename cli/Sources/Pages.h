#include <stddef.h>
#include <stdint.h>

int recovery_mac_key(const uint8_t *key, const uint8_t *salt, uint8_t *out);
int recovery_verify_page(const uint8_t *page, uint32_t number, const uint8_t *mac_key);
int recovery_decode_page(const uint8_t *page, uint32_t number, const uint8_t *key,
                         const uint8_t *mac_key, uint8_t *out);
int recovery_encode_page(const uint8_t *plain, uint32_t number, const uint8_t *key,
                         const uint8_t *mac_key, const uint8_t *salt, uint8_t *out);
int recovery_is_legacy_sqlcipher3_page(const uint8_t *data, size_t len, const uint8_t *key);
void recovery_zero_bytes(void *ptr, size_t len);
int recovery_wechat_process_running(void);
