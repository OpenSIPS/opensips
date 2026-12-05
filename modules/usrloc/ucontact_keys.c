/* Atomic contact metadata publication. Caller holds the usrloc record lock. */
#include "ucontact.h"
#include "kv_store.h"

static int clone_contact_key(void *param, str key, void *value)
{
	if (!value) /* an earlier failed single-key insert may leave an empty slot */
		return 0;
	return kv_put((map_t)param, &key, (int_str_t *)value) ? 0 : -1;
}

int put_ucontact_keys(ucontact_t *c, const str *keys,
                     const int_str_t *values, unsigned int count)
{
	unsigned int i;
	map_t old, staged = map_create(AVLMAP_SHARED);
	if (!staged)
		return -1;
	if (c->kv_storage &&
	        map_for_each(c->kv_storage, clone_contact_key, staged) != 0)
		goto fail;
	for (i = 0; i < count; i++)
		if (!kv_put(staged, &keys[i], &values[i]))
			goto fail;
	old = c->kv_storage;
	c->kv_storage = staged;
	if (old)
		store_destroy(old);
	return 0;
fail:
	store_destroy(staged);
	return -1;
}
