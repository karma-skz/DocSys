#ifndef NM_REGISTRY_H
#define NM_REGISTRY_H

// Register or update an SS node with its address and comma-separated file list
int nm_registry_register(const char *addr, const char *files_csv);

// Emit registry dump using provided emitter (printf-like). Returns 0 on success.
int nm_registry_dump_lines(int (*emit)(const char *fmt, ...));
int nm_registry_dump_fd(int cfd);

// Lightweight view of SS nodes for scheduling decisions
typedef struct {
	char addr[128];
	unsigned file_count;
} nm_node_info_t;

// Fill out[0..ret-1] with nodes; returns count (<= max), or -1 on error
int nm_registry_list(nm_node_info_t *out, int max);

#endif // NM_REGISTRY_H
