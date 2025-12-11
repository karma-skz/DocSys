#ifndef CLI_RENDER_H
#define CLI_RENDER_H

#include <stddef.h>

// Initialization (no-op for now)
void cr_init(void);

// Simple colored messages
void cr_success(const char *msg);
void cr_error(const char *msg);
void cr_info(const char *msg);

// Render a simple list with a title
void cr_render_list(const char *title, const char **items, size_t count);

// Render a table with headers and rows (each row is an array of strings length cols)
void cr_render_table(const char *title, const char **headers, size_t cols, const char ***rows, size_t rows_count);

// High-level helpers for common outputs
void cr_render_view_simple(const char **names, size_t n);
void cr_render_view_long(const char **lines, size_t n); // expects lines of "name | words | chars | last_access | owner"
void cr_render_info_kv(const char *ok_line);            // parse OK line from NM INFO
// Pretty: render INFO as a 2-column table (Key | Value)
void cr_render_info_table(const char *ok_line);
void cr_render_checkpoints(const char **tags, size_t n);

// Render a generic status line (OK ... / ERR ... ) with premium styling
void cr_render_status(const char *line);

#endif
