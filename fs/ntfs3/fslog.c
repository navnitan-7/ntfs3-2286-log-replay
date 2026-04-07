/*
 * Minimal excerpt (assessment cpp_4/2286) — vulnerable baseline: double
 * norm_file_page() mutates l_size twice; upstream uses a single conditional call.
 */
#define PAGE_SIZE 4096
#define DefaultLogPageSize 4096

struct ntfs_inode;

typedef unsigned long long u64;
typedef unsigned short u16;
typedef unsigned int u32;
typedef _Bool bool;

#define true 1
#define false 0

u32 norm_file_page(u32 ps, u32 *l_size, bool allow_default);

int log_replay(struct ntfs_inode *ni, bool *initialized)
{
    u32 l_size = 0;
    u32 page_size;
    u64 t64;
    u16 t16;
    u32 t32;

    /* Get the size of page. NOTE: To replay we can use default page. */
#if PAGE_SIZE >= DefaultLogPageSize && PAGE_SIZE <= DefaultLogPageSize * 2
    page_size = norm_file_page(PAGE_SIZE, &l_size, true);
#else
    page_size = norm_file_page(PAGE_SIZE, &l_size, false);
#endif

    if (!page_size)
        return -EINVAL;
    (void)ni;
    (void)initialized;
    return 0;
}
