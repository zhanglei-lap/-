#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <math.h>
#include <windows.h>

// ===================== 宏定义与常量 =====================
#define MAX_IP_LEN 16
#define MAX_LINE_LEN 1024
#define MAX_PROTOCOL_NUM 256
#define INIT_NODE_CAPACITY 1024
#define INIT_EDGE_CAPACITY 2048
#define STAR_MIN_EDGE 20  // 星型结构最小边缘节点数
#define MAX_PATH_LEN 256
// 协议编号定义
#define PROTOCOL_ICMP 1
#define PROTOCOL_TCP 6
#define PROTOCOL_UDP 17

// ===================== 数据结构定义 =====================
// 协议流量统计结构体
typedef struct {
    unsigned long long total_data;  // 该协议总流量
    double total_duration;          // 该协议总会话时长
    int session_count;              // 该协议会话数
} ProtocolStat;

// 边结构体（有向边：源IP -> 目的IP）
typedef struct Edge {
    int dest_node_idx;              // 目的节点在节点数组中的索引
    unsigned long long total_data;  // 会话总流量
    double total_duration;          // 会话总时长
    double congestion;              // 拥塞程度 = 总流量/总时长
    ProtocolStat proto_stat[MAX_PROTOCOL_NUM]; // 分协议统计
    struct Edge* next;              // 邻接表后继指针
} Edge;

// 节点结构体（IP节点）
typedef struct {
    char ip[MAX_IP_LEN];            // IP地址字符串
    unsigned long long send_data;   // 总发送流量
    unsigned long long recv_data;   // 总接收流量
    unsigned long long send_https_data; // HTTPS发送流量
    unsigned long long recv_https_data; // HTTPS接收流量
    ProtocolStat proto_stat[MAX_PROTOCOL_NUM]; // 分协议统计
    Edge* first_edge;               // 邻接表头指针
    int in_degree;                  // 入度
    int out_degree;                 // 出度
} Node;

// 图结构体（邻接表实现）
typedef struct {
    Node* nodes;        // 节点数组
    int node_count;     // 当前节点数
    int node_capacity;  // 节点数组容量
    int edge_count;     // 总边数
} Graph;

// 路径查找结果结构体
typedef struct {
    int path[MAX_PATH_LEN]; // 路径上的节点索引数组
    int hop_count;          // 跳数
    double total_congestion;// 总拥塞程度
    bool is_valid;          // 路径是否有效
} PathResult;

// ===================== 工具函数实现 =====================
// 哈希函数：IP字符串转索引，快速查找IP是否已存在
int ip_hash(const char* ip, int capacity) {
    unsigned long hash = 5381;
    int c;
    while ((c = *ip++)) {
        hash = ((hash << 5) + hash) + c;
    }
    return hash % capacity;
}

// 查找IP对应的节点索引，不存在返回-1
int find_node_idx(Graph* graph, const char* ip) {
    for (int i = 0; i < graph->node_count; i++) {
        if (strcmp(graph->nodes[i].ip, ip) == 0) {
            return i;
        }
    }
    return -1;
}

// 添加新IP节点，返回节点索引
int add_node(Graph* graph, const char* ip) {
    // 扩容判断
    if (graph->node_count >= graph->node_capacity) {
        int new_cap = graph->node_capacity * 2;
        Node* new_nodes = realloc(graph->nodes, new_cap * sizeof(Node));
        if (!new_nodes) {
            printf("内存分配失败！\n");
            exit(-1);
        }
        graph->nodes = new_nodes;
        graph->node_capacity = new_cap;
    }
    // 初始化新节点
    strcpy(graph->nodes[graph->node_count].ip, ip);
    graph->nodes[graph->node_count].send_data = 0;
    graph->nodes[graph->node_count].recv_data = 0;
    graph->nodes[graph->node_count].first_edge = NULL;
    graph->nodes[graph->node_count].in_degree = 0;
    graph->nodes[graph->node_count].out_degree = 0;
    memset(graph->nodes[graph->node_count].proto_stat, 0, sizeof(ProtocolStat) * MAX_PROTOCOL_NUM);
    return graph->node_count++;
}

// 初始化图
Graph* init_graph() {
    Graph* graph = (Graph*)malloc(sizeof(Graph));
    if (!graph) {
        printf("图内存分配失败！\n");
        exit(-1);
    }
    graph->node_capacity = INIT_NODE_CAPACITY;
    graph->node_count = 0;
    graph->edge_count = 0;
    graph->nodes = (Node*)malloc(INIT_NODE_CAPACITY * sizeof(Node));
    if (!graph->nodes) {
        printf("节点数组内存分配失败！\n");
        free(graph);
        exit(-1);
    }
    memset(graph->nodes, 0, INIT_NODE_CAPACITY * sizeof(Node));
    return graph;
}

// 释放边内存
void free_edges(Edge* edge) {
    while (edge) {
        Edge* temp = edge;
        edge = edge->next;
        free(temp);
    }
}

// 释放图内存
void free_graph(Graph* graph) {
    if (!graph) return;
    for (int i = 0; i < graph->node_count; i++) {
        free_edges(graph->nodes[i].first_edge);
    }
    free(graph->nodes);
    free(graph);
}

// 【核心修改】支持空列的CSV行分割函数，解决原strtok合并连续逗号的问题
// 输入：line=待分割行，result=分割结果数组，max_split=最大分割列数
// 返回：实际分割出的列数
int split_csv_line(char* line, char** result, int max_split) {
    int count = 0;
    char* start = line;
    char* current = line;

    if (max_split <= 0 || line == NULL) return 0;

    while (*current != '\0' && count < max_split) {
        // 遇到分隔符，或行尾，完成一列分割
        if (*current == ',' || *current == '\r' || *current == '\n') {
            result[count++] = start;
            *current = '\0'; // 截断字符串，分割列
            start = current + 1; // 下一列起始位置
        }
        current++;
    }

    // 处理最后一列（行尾无逗号的情况）
    if (count < max_split && *start != '\0') {
        result[count++] = start;
    }

    return count;
}

// IP地址范围判断：判断ip是否在start_ip和end_ip之间
bool ip_in_range(const char* ip, const char* start_ip, const char* end_ip) {
    unsigned int ip_num, start_num, end_num;
    unsigned int a, b, c, d;
    // 转换IP为32位无符号整数
    sscanf(ip, "%u.%u.%u.%u", &a, &b, &c, &d);
    ip_num = (a << 24) | (b << 16) | (c << 8) | d;
    sscanf(start_ip, "%u.%u.%u.%u", &a, &b, &c, &d);
    start_num = (a << 24) | (b << 16) | (c << 8) | d;
    sscanf(end_ip, "%u.%u.%u.%u", &a, &b, &c, &d);
    end_num = (a << 24) | (b << 16) | (c << 8) | d;
    return (ip_num >= start_num && ip_num <= end_num);
}

// ===================== 核心功能1：CSV数据读取与图构建 =====================
// 添加/更新边，合并同源目IP的会话
void add_or_update_edge(Graph* graph, int src_idx, int dest_idx, int protocol, int src_port, int dst_port, unsigned long long data_size, double duration) {
    // 【修复警告】标记未使用的参数，消除编译警告
    (void)src_port; // 源端口当前未使用，标记以避免警告
    // dst_port 用于HTTPS检测，不标记为未使用

    Node* src_node = &graph->nodes[src_idx];
    Edge* edge = src_node->first_edge;
    bool edge_exists = false;
    
    // 查找已存在的边
    while (edge) {
        if (edge->dest_node_idx == dest_idx) {
            // 合并统计数据
            edge->total_data += data_size;
            edge->total_duration += duration;
            edge->congestion = edge->total_data / (edge->total_duration > 0 ? edge->total_duration : 1);
            edge->proto_stat[protocol].total_data += data_size;
            edge->proto_stat[protocol].total_duration += duration;
            edge->proto_stat[protocol].session_count++;
            edge_exists = true;
            break;
        }
        edge = edge->next;
    }
    
    if (!edge_exists) {
        // 新建边
        Edge* new_edge = (Edge*)malloc(sizeof(Edge));
        if (!new_edge) {
            printf("边内存分配失败！\n");
            exit(-1);
        }
        new_edge->dest_node_idx = dest_idx;
        new_edge->total_data = data_size;
        new_edge->total_duration = duration;
        new_edge->congestion = data_size / (duration > 0 ? duration : 1);
        new_edge->next = src_node->first_edge;
        memset(new_edge->proto_stat, 0, sizeof(ProtocolStat) * MAX_PROTOCOL_NUM);
        new_edge->proto_stat[protocol].total_data = data_size;
        new_edge->proto_stat[protocol].total_duration = duration;
        new_edge->proto_stat[protocol].session_count = 1;
        // 插入邻接表头
        src_node->first_edge = new_edge;
        src_node->out_degree++;
        graph->nodes[dest_idx].in_degree++;
        graph->edge_count++;
    }
    
    // 更新节点的收发流量和协议统计（无论是新边还是已有边都需要更新）
    src_node->send_data += data_size;
    src_node->proto_stat[protocol].total_data += data_size;
    src_node->proto_stat[protocol].total_duration += duration;
    src_node->proto_stat[protocol].session_count++;
    
    // 【修复HTTPS流量统计】统计TCP协议且涉及端口443的流量（请求和响应）
    if (protocol == PROTOCOL_TCP) {
        // 情况1：目的端口443（客户端 -> 服务器）
        if (dst_port == 443) {
            src_node->send_https_data += data_size;
            graph->nodes[dest_idx].recv_https_data += data_size;
        }
        // 情况2：源端口443（服务器 -> 客户端）
        if (src_port == 443) {
            src_node->send_https_data += data_size;
            graph->nodes[dest_idx].recv_https_data += data_size;
        }
    }
    
    graph->nodes[dest_idx].recv_data += data_size;
    graph->nodes[dest_idx].proto_stat[protocol].total_data += data_size;
    graph->nodes[dest_idx].proto_stat[protocol].total_duration += duration;
    graph->nodes[dest_idx].proto_stat[protocol].session_count++;
}

// 【核心修改】从CSV文件读取数据并构建图，支持不完整行容错解析
Graph* build_graph_from_csv(const char* csv_path) {
    FILE* fp = fopen(csv_path, "r");
    if (!fp) {
        printf("无法打开CSV文件：%s\n", csv_path);
        return NULL;
    }
    Graph* graph = init_graph();
    char line[MAX_LINE_LEN];
    char* fields[8];
    int line_num = 0;
    int success_count = 0;
    int skip_count = 0;

    // 跳过表头
    if (fgets(line, MAX_LINE_LEN, fp) == NULL) {
        printf("CSV文件为空！\n");
        fclose(fp);
        free_graph(graph);
        return NULL;
    }

    // 逐行读取数据
    while (fgets(line, MAX_LINE_LEN, fp) != NULL) {
        line_num++;
        // 跳过空行
        if (strlen(line) < 2) {
            skip_count++;
            continue;
        }

        // 分割csv行，支持空列
        int field_count = split_csv_line(line, fields, 8);

        // 【核心修改】仅当第一列（源IP）为空时才跳过，其他列缺失均使用默认值
        if (field_count < 1 || strlen(fields[0]) < 7) {
            printf("第%d行源IP地址非法，跳过\n", line_num);
            skip_count++;
            continue;
        }

        // 【核心修改】逐列解析，缺失列自动置0/空字符串
        char* src_ip = fields[0];
        char* dest_ip = (field_count >= 2 && strlen(fields[1]) >= 7) ? fields[1] : "0.0.0.0";
        int protocol = (field_count >= 3 && strlen(fields[2]) > 0) ? atoi(fields[2]) : 0;
        int src_port = (field_count >= 4 && strlen(fields[3]) > 0) ? atoi(fields[3]) : 0;
        int dst_port = (field_count >= 5 && strlen(fields[4]) > 0) ? atoi(fields[4]) : 0;
        unsigned long long data_size = (field_count >= 6 && strlen(fields[5]) > 0) ? atoll(fields[5]) : 0;
        double duration = (field_count >= 7 && strlen(fields[6]) > 0) ? atof(fields[6]) : 0.001;

        // 查找/添加源节点和目的节点
        int src_idx = find_node_idx(graph, src_ip);
        if (src_idx == -1) src_idx = add_node(graph, src_ip);
        int dest_idx = find_node_idx(graph, dest_ip);
        if (dest_idx == -1) dest_idx = add_node(graph, dest_ip);

        // 添加/更新边
        add_or_update_edge(graph, src_idx, dest_idx, protocol, src_port, dst_port, data_size, duration);
        success_count++;
    }

    fclose(fp);
    printf("CSV解析完成！总行数：%d，成功加载：%d行，跳过：%d行\n", line_num, success_count, skip_count);
    printf("图构建完成！节点数：%d，边数：%d\n", graph->node_count, graph->edge_count);
    return graph;
}

// ===================== 核心功能2：流量排序功能 =====================
// 节点流量排序辅助结构体
typedef struct {
    int node_idx;
    unsigned long long total_data;
    double send_ratio; // 发送流量占比
} NodeTraffic;

// 比较函数：总流量降序
int cmp_traffic_desc(const void* a, const void* b) {
    NodeTraffic* na = (NodeTraffic*)a;
    NodeTraffic* nb = (NodeTraffic*)b;
    return (nb->total_data > na->total_data) - (nb->total_data < na->total_data);
}

// 1. 所有节点按总流量排序
void sort_all_node_traffic(Graph* graph) {
    if (graph->node_count == 0) {
        printf("无节点数据！\n");
        return;
    }
    NodeTraffic* traffic_list = (NodeTraffic*)malloc(graph->node_count * sizeof(NodeTraffic));
    if (!traffic_list) {
        printf("内存分配失败！\n");
        return;
    }
    // 填充数据
    for (int i = 0; i < graph->node_count; i++) {
        traffic_list[i].node_idx = i;
        traffic_list[i].total_data = graph->nodes[i].send_data + graph->nodes[i].recv_data;
        unsigned long long total = traffic_list[i].total_data;
        traffic_list[i].send_ratio = total > 0 ? (double)graph->nodes[i].send_data / total : 0;
    }
    // 排序
    qsort(traffic_list, graph->node_count, sizeof(NodeTraffic), cmp_traffic_desc);
    // 输出结果
    printf("\n==================== 节点总流量排序（TOP20） ====================\n");
    printf("排名\tIP地址\t\t\t总流量(字节)\t发送占比\n");
    printf("------------------------------------------------------------\n");
    for (int i = 0; i < graph->node_count && i < 20; i++) {
        int idx = traffic_list[i].node_idx;
        printf("%d\t%s\t\t%llu\t\t%.2f%%\n",
               i+1,
               graph->nodes[idx].ip,
               traffic_list[i].total_data,
               traffic_list[i].send_ratio * 100);
    }
    free(traffic_list);
}

// 2. 筛选HTTPS节点并按流量排序
void sort_https_node_traffic(Graph* graph) {
    if (graph->node_count == 0) {
        printf("无节点数据！\n");
        return;
    }
    NodeTraffic* https_list = (NodeTraffic*)malloc(graph->node_count * sizeof(NodeTraffic));
    if (!https_list) {
        printf("内存分配失败！\n");
        return;
    }
    int https_count = 0;
    // 筛选HTTPS节点：使用节点的HTTPS流量字段（send_https_data + recv_https_data）
    for (int i = 0; i < graph->node_count; i++) {
        Node* node = &graph->nodes[i];
        unsigned long long https_total = node->send_https_data + node->recv_https_data;
        if (https_total > 0) {
            https_list[https_count].node_idx = i;
            https_list[https_count].total_data = https_total;
            https_count++;
        }
    }
    // 排序
    qsort(https_list, https_count, sizeof(NodeTraffic), cmp_traffic_desc);
    // 输出结果
    printf("\n==================== HTTPS节点流量排序（TOP20） ====================\n");
    printf("排名\tIP地址\t\t\tHTTPS总流量(字节)\n");
    printf("------------------------------------------------------------\n");
    for (int i = 0; i < https_count && i < 20; i++) {
        int idx = https_list[i].node_idx;
        printf("%d\t%s\t\t%llu\n",
               i+1,
               graph->nodes[idx].ip,
               https_list[i].total_data);
    }
    free(https_list);
}

// 3. 筛选单向流量占比>80%的节点并排序
void sort_unidirectional_node(Graph* graph) {
    if (graph->node_count == 0) {
        printf("无节点数据！\n");
        return;
    }
    NodeTraffic* uni_list = (NodeTraffic*)malloc(graph->node_count * sizeof(NodeTraffic));
    if (!uni_list) {
        printf("内存分配失败！\n");
        return;
    }
    int uni_count = 0;
    // 筛选单向流量占比>80%的节点
    for (int i = 0; i < graph->node_count; i++) {
        Node* node = &graph->nodes[i];
        unsigned long long total = node->send_data + node->recv_data;
        if (total == 0) continue;
        double send_ratio = (double)node->send_data / total;
        if (send_ratio > 0.8) {
            uni_list[uni_count].node_idx = i;
            uni_list[uni_count].total_data = total;
            uni_list[uni_count].send_ratio = send_ratio;
            uni_count++;
        }
    }
    // 排序
    qsort(uni_list, uni_count, sizeof(NodeTraffic), cmp_traffic_desc);
    // 输出结果
    printf("\n==================== 单向流量占比>80%%的节点排序（TOP20） ====================\n");
    printf("排名\tIP地址\t\t\t总流量(字节)\t发送占比\n");
    printf("------------------------------------------------------------\n");
    for (int i = 0; i < uni_count && i < 20; i++) {
        int idx = uni_list[i].node_idx;
        printf("%d\t%s\t\t%llu\t\t%.2f%%\n",
               i+1,
               graph->nodes[idx].ip,
               uni_list[i].total_data,
               uni_list[i].send_ratio * 100);
    }
    free(uni_list);
}

// ===================== 核心功能3：路径查找功能 =====================
// BFS查找跳数最小的路径
PathResult find_min_hop_path(Graph* graph, int start_idx, int end_idx) {
    PathResult result = {0};
    result.is_valid = false;
    if (start_idx == end_idx) {
        result.path[0] = start_idx;
        result.hop_count = 0;
        result.is_valid = true;
        return result;
    }
    // 访问标记、前驱节点、队列
    bool* visited = (bool*)calloc(graph->node_count, sizeof(bool));
    int* prev = (int*)malloc(graph->node_count * sizeof(int));
    int* queue = (int*)malloc(graph->node_count * sizeof(int));
    for (int i = 0; i < graph->node_count; i++) prev[i] = -1;
    int front = 0, rear = 0;
    queue[rear++] = start_idx;
    visited[start_idx] = true;
    bool found = false;
    // BFS主循环
    while (front < rear && !found) {
        int curr = queue[front++];
        Edge* edge = graph->nodes[curr].first_edge;
        while (edge) {
            int next = edge->dest_node_idx;
            if (!visited[next]) {
                visited[next] = true;
                prev[next] = curr;
                if (next == end_idx) {
                    found = true;
                    break;
                }
                queue[rear++] = next;
            }
            edge = edge->next;
        }
    }
    // 回溯路径
    if (found) {
        int curr = end_idx;
        int path_len = 0;
        while (curr != -1) {
            result.path[MAX_PATH_LEN - 1 - path_len] = curr;
            path_len++;
            curr = prev[curr];
        }
        // 调整路径顺序
        for (int i = 0; i < path_len; i++) {
            result.path[i] = result.path[MAX_PATH_LEN - path_len + i];
        }
        result.hop_count = path_len - 1;
        result.is_valid = true;
        // 计算总拥塞
        result.total_congestion = 0;
        for (int i = 0; i < result.hop_count; i++) {
            int u = result.path[i];
            int v = result.path[i+1];
            Edge* e = graph->nodes[u].first_edge;
            while (e) {
                if (e->dest_node_idx == v) {
                    result.total_congestion += e->congestion;
                    break;
                }
                e = e->next;
            }
        }
    }
    free(visited);
    free(prev);
    free(queue);
    return result;
}

// Dijkstra算法查找拥塞最小的路径
PathResult find_min_congestion_path(Graph* graph, int start_idx, int end_idx) {
    PathResult result = {0};
    result.is_valid = false;
    if (start_idx == end_idx) {
        result.path[0] = start_idx;
        result.hop_count = 0;
        result.total_congestion = 0;
        result.is_valid = true;
        return result;
    }
    // 距离数组、访问标记、前驱节点
    double* dist = (double*)malloc(graph->node_count * sizeof(double));
    bool* visited = (bool*)calloc(graph->node_count, sizeof(bool));
    int* prev = (int*)malloc(graph->node_count * sizeof(int));
    for (int i = 0; i < graph->node_count; i++) {
        dist[i] = INFINITY;
        prev[i] = -1;
    }
    dist[start_idx] = 0;
    // Dijkstra主循环
    for (int i = 0; i < graph->node_count; i++) {
        // 找距离最小的未访问节点
        int u = -1;
        double min_dist = INFINITY;
        for (int j = 0; j < graph->node_count; j++) {
            if (!visited[j] && dist[j] < min_dist) {
                min_dist = dist[j];
                u = j;
            }
        }
        if (u == -1 || u == end_idx) break;
        visited[u] = true;
        // 松弛操作
        Edge* edge = graph->nodes[u].first_edge;
        while (edge) {
            int v = edge->dest_node_idx;
            if (!visited[v] && dist[u] + edge->congestion < dist[v]) {
                dist[v] = dist[u] + edge->congestion;
                prev[v] = u;
            }
            edge = edge->next;
        }
    }
    // 回溯路径
    if (dist[end_idx] < INFINITY) {
        int curr = end_idx;
        int path_len = 0;
        while (curr != -1) {
            result.path[MAX_PATH_LEN - 1 - path_len] = curr;
            path_len++;
            curr = prev[curr];
        }
        // 调整路径顺序
        for (int i = 0; i < path_len; i++) {
            result.path[i] = result.path[MAX_PATH_LEN - path_len + i];
        }
        result.hop_count = path_len - 1;
        result.total_congestion = dist[end_idx];
        result.is_valid = true;
    }
    free(dist);
    free(visited);
    free(prev);
    return result;
}

// 路径查找主函数
void path_search_main(Graph* graph, const char* start_ip, const char* end_ip) {
    int start_idx = find_node_idx(graph, start_ip);
    int end_idx = find_node_idx(graph, end_ip);
    if (start_idx == -1 || end_idx == -1) {
        printf("源IP或目的IP不存在！\n");
        return;
    }
    // 查找两条路径
    PathResult min_hop = find_min_hop_path(graph, start_idx, end_idx);
    PathResult min_congestion = find_min_congestion_path(graph, start_idx, end_idx);
    printf("\n==================== 路径查找结果 ====================\n");
    printf("源IP：%s -> 目的IP：%s\n", start_ip, end_ip);
    printf("------------------------------------------------------------\n");
    // 输出跳数最小路径
    if (min_hop.is_valid) {
        printf("【跳数最小路径】\n");
        printf("跳数：%d，总拥塞程度：%.2f\n", min_hop.hop_count, min_hop.total_congestion);
        printf("路径：");
        for (int i = 0; i <= min_hop.hop_count; i++) {
            printf("%s", graph->nodes[min_hop.path[i]].ip);
            if (i < min_hop.hop_count) printf(" -> ");
        }
        printf("\n");
    } else {
        printf("【跳数最小路径】未找到可达路径\n");
    }
    printf("------------------------------------------------------------\n");
    // 输出拥塞最小路径
    if (min_congestion.is_valid) {
        printf("【拥塞最小路径】\n");
        printf("跳数：%d，总拥塞程度：%.2f\n", min_congestion.hop_count, min_congestion.total_congestion);
        printf("路径：");
        for (int i = 0; i <= min_congestion.hop_count; i++) {
            printf("%s", graph->nodes[min_congestion.path[i]].ip);
            if (i < min_congestion.hop_count) printf(" -> ");
        }
        printf("\n");
    } else {
        printf("【拥塞最小路径】未找到可达路径\n");
    }
}

// ===================== 扩展功能1：星型结构检测 =====================
void detect_star_structure(Graph* graph) {
    printf("\n==================== 星型结构检测结果 ====================\n");
    int star_count = 0;
    // 遍历每个节点作为候选中心节点
    for (int center_idx = 0; center_idx < graph->node_count; center_idx++) {
        Node* center_node = &graph->nodes[center_idx];
        int edge_node_count = 0;
        int edge_nodes[INIT_NODE_CAPACITY];
        // 【修复警告】删除未使用的is_star变量

        // 遍历中心节点的所有出边，收集边缘节点
        Edge* edge = center_node->first_edge;
        while (edge && edge_node_count < INIT_NODE_CAPACITY) {
            int edge_idx = edge->dest_node_idx;
            // 检查边缘节点是否只和中心节点相连（入度+出度=1）
            Node* edge_node = &graph->nodes[edge_idx];
            if (edge_node->in_degree + edge_node->out_degree == 1) {
                edge_nodes[edge_node_count++] = edge_idx;
            }
            edge = edge->next;
        }
        // 检查入边的边缘节点
        for (int i = 0; i < graph->node_count; i++) {
            if (i == center_idx) continue;
            Edge* e = graph->nodes[i].first_edge;
            while (e) {
                if (e->dest_node_idx == center_idx) {
                    Node* edge_node = &graph->nodes[i];
                    if (edge_node->in_degree + edge_node->out_degree == 1) {
                        // 去重
                        bool exist = false;
                        for (int j = 0; j < edge_node_count; j++) {
                            if (edge_nodes[j] == i) {
                                exist = true;
                                break;
                            }
                        }
                        if (!exist && edge_node_count < INIT_NODE_CAPACITY) {
                            edge_nodes[edge_node_count++] = i;
                        }
                    }
                }
                e = e->next;
            }
        }
        // 判断是否符合星型结构定义
        if (edge_node_count >= STAR_MIN_EDGE) {
            star_count++;
            printf("\n【星型结构%d】中心节点：%s\n", star_count, center_node->ip);
            printf("相连边缘节点（共%d个）：\n", edge_node_count);
            for (int i = 0; i < edge_node_count; i++) {
                printf("%s", graph->nodes[edge_nodes[i]].ip);
                if ((i+1) % 5 == 0) printf("\n");
                else if (i < edge_node_count -1) printf("、");
            }
            printf("\n");
        }
    }
    if (star_count == 0) {
        printf("未检测到符合要求的星型结构（中心节点需连接≥20个仅与它通信的边缘节点）\n");
    } else {
        printf("\n共检测到%d个星型结构\n", star_count);
    }
}

// ===================== 扩展功能2：自定义安全规则检测 =====================
void security_rule_check(Graph* graph, const char* target_ip, const char* range_start, const char* range_end, bool is_allow) {
    printf("\n==================== 安全规则检测结果 ====================\n");
    printf("规则：IP地址%s %s与[%s - %s]范围内的IP建立会话\n",
           target_ip, is_allow ? "允许" : "禁止", range_start, range_end);
    printf("------------------------------------------------------------\n");
    int violate_count = 0;
    int target_idx = find_node_idx(graph, target_ip);
    if (target_idx == -1) {
        printf("目标IP %s 不存在！\n", target_ip);
        return;
    }
    // 检查目标IP作为源地址的会话
    Edge* edge = graph->nodes[target_idx].first_edge;
    while (edge) {
        const char* dest_ip = graph->nodes[edge->dest_node_idx].ip;
        bool in_range = ip_in_range(dest_ip, range_start, range_end);
        // 禁止模式：在范围内则违规；允许模式：不在范围内则违规
        if ((!is_allow && in_range) || (is_allow && !in_range)) {
            violate_count++;
            printf("违规会话%d：%s -> %s，总流量：%llu字节\n",
                   violate_count, target_ip, dest_ip, edge->total_data);
        }
        edge = edge->next;
    }
    // 检查目标IP作为目的地址的会话
    for (int i = 0; i < graph->node_count; i++) {
        if (i == target_idx) continue;
        Edge* e = graph->nodes[i].first_edge;
        while (e) {
            if (e->dest_node_idx == target_idx) {
                const char* src_ip = graph->nodes[i].ip;
                bool in_range = ip_in_range(src_ip, range_start, range_end);
                if ((!is_allow && in_range) || (is_allow && !in_range)) {
                    violate_count++;
                    printf("违规会话%d：%s -> %s，总流量：%llu字节\n",
                           violate_count, src_ip, target_ip, e->total_data);
                }
            }
            e = e->next;
        }
    }
    if (violate_count == 0) {
        printf("未检测到违规会话\n");
    } else {
        printf("\n共检测到%d条违规会话\n", violate_count);
    }
}

// ===================== 升级功能：PCAP文件解析（可选） =====================
// 需安装libpcap库，编译时加 -lpcap 参数
#ifdef HAVE_LIBPCAP
#include <pcap.h>
// 以太网帧头长度
#define ETH_HDR_LEN 14
// IP头结构体
typedef struct {
    unsigned char  version_ihl;
    unsigned char  tos;
    unsigned short total_len;
    unsigned short id;
    unsigned short frag_off;
    unsigned char  ttl;
    unsigned char  protocol;
    unsigned short checksum;
    unsigned int   src_ip;
    unsigned int   dest_ip;
} IpHeader;
// TCP头结构体
typedef struct {
    unsigned short src_port;
    unsigned short dest_port;
    unsigned int   seq;
    unsigned int   ack;
    unsigned char  data_off_res;
    unsigned char  flags;
    unsigned short window;
    unsigned short checksum;
    unsigned short urg_ptr;
} TcpHeader;
// UDP头结构体
typedef struct {
    unsigned short src_port;
    unsigned short dest_port;
    unsigned short len;
    unsigned short checksum;
} UdpHeader;
// 从pcap文件提取数据并构建图
Graph* build_graph_from_pcap(const char* pcap_path) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* handle = pcap_open_offline(pcap_path, errbuf);
    if (!handle) {
        printf("无法打开pcap文件：%s，错误：%s\n", pcap_path, errbuf);
        return NULL;
    }
    // 仅处理IPV4数据包
    if (pcap_datalink(handle) != DLT_EN10MB) {
        printf("仅支持以太网链路层的pcap文件！\n");
        pcap_close(handle);
        return NULL;
    }
    Graph* graph = init_graph();
    struct pcap_pkthdr* pkt_header;
    const u_char* pkt_data;
    int pkt_count = 0;
    int ip_pkt_count = 0;
    // 逐包解析
    while (pcap_next_ex(handle, &pkt_header, &pkt_data) >= 0) {
        pkt_count++;
        // 跳过过短的数据包
        if (pkt_header->caplen < ETH_HDR_LEN + sizeof(IpHeader)) continue;
        // 解析IP头
        IpHeader* ip_hdr = (IpHeader*)(pkt_data + ETH_HDR_LEN);
        int ip_hdr_len = (ip_hdr->version_ihl & 0x0F) * 4;
        if (ip_hdr_len < 20) continue;
        ip_pkt_count++;
        int protocol = ip_hdr->protocol;
        unsigned int src_ip_addr = ntohl(ip_hdr->src_ip);
        unsigned int dest_ip_addr = ntohl(ip_hdr->dest_ip);
        unsigned short data_len = ntohs(ip_hdr->total_len) - ip_hdr_len;
        // 转换IP为字符串
        char src_ip[MAX_IP_LEN], dest_ip[MAX_IP_LEN];
        sprintf(src_ip, "%u.%u.%u.%u",
                (src_ip_addr >> 24) & 0xFF,
                (src_ip_addr >> 16) & 0xFF,
                (src_ip_addr >> 8) & 0xFF,
                src_ip_addr & 0xFF);
        sprintf(dest_ip, "%u.%u.%u.%u",
                (dest_ip_addr >> 24) & 0xFF,
                (dest_ip_addr >> 16) & 0xFF,
                (dest_ip_addr >> 8) & 0xFF,
                dest_ip_addr & 0xFF);
        // 解析端口
        unsigned short src_port = 0, dest_port = 0;
        if (protocol == PROTOCOL_TCP) {
            if (pkt_header->caplen < ETH_HDR_LEN + ip_hdr_len + sizeof(TcpHeader)) continue;
            TcpHeader* tcp_hdr = (TcpHeader*)(pkt_data + ETH_HDR_LEN + ip_hdr_len);
            src_port = ntohs(tcp_hdr->src_port);
            dest_port = ntohs(tcp_hdr->dest_port);
        } else if (protocol == PROTOCOL_UDP) {
            if (pkt_header->caplen < ETH_HDR_LEN + ip_hdr_len + sizeof(UdpHeader)) continue;
            UdpHeader* udp_hdr = (UdpHeader*)(pkt_data + ETH_HDR_LEN + ip_hdr_len);
            src_port = ntohs(udp_hdr->src_port);
            dest_port = ntohs(udp_hdr->dest_port);
        } else if (protocol == PROTOCOL_ICMP) {
            src_port = 0;
            dest_port = 0;
        } else {
            continue; // 跳过其他协议
        }
        // 查找/添加节点
        int src_idx = find_node_idx(graph, src_ip);
        if (src_idx == -1) src_idx = add_node(graph, src_ip);
        int dest_idx = find_node_idx(graph, dest_ip);
        if (dest_idx == -1) dest_idx = add_node(graph, dest_ip);
        // 添加/更新边，会话时长这里用包到达时间差简化处理
        static double first_pkt_time = 0;
        if (first_pkt_time == 0) first_pkt_time = pkt_header->ts.tv_sec + pkt_header->ts.tv_usec / 1000000.0;
        double curr_time = pkt_header->ts.tv_sec + pkt_header->ts.tv_usec / 1000000.0;
        double duration = curr_time - first_pkt_time;
        if (duration < 0.001) duration = 0.001;
        add_or_update_edge(graph, src_idx, dest_idx, protocol, src_port, dest_port, data_len, duration);
    }
    pcap_close(handle);
    printf("pcap解析完成！共处理%d个数据包，其中IP数据包%d个\n", pkt_count, ip_pkt_count);
    printf("图构建完成！节点数：%d，边数：%d\n", graph->node_count, graph->edge_count);
    return graph;
}
#endif

// ===================== 主函数：命令行交互入口 =====================
int main(int argc, char* argv[]) {
    // 设置控制台输出编码为UTF-8，解决中文乱码
    SetConsoleOutputCP(65001);
    Graph* graph = NULL;
    char csv_path[256] = "D:\\\\vscode_code\\network_doubao\\network_data.csv";
    char pcap_path[256] = "";
    char start_ip[MAX_IP_LEN] = {0};
    char end_ip[MAX_IP_LEN] = {0};
    char rule_ip[MAX_IP_LEN] = {0};
    char rule_start[MAX_IP_LEN] = {0};
    char rule_end[MAX_IP_LEN] = {0};
    bool rule_allow = false;

    // 【修复警告】标记未使用的pcap_path，消除无HAVE_LIBPCAP时的警告
    (void)pcap_path;

    // 命令行参数解析
    if (argc >= 2) {
        strcpy(csv_path, argv[1]);
    }
    // 加载数据
    printf("===== 网络流量分析与异常检测系统 =====\n");
    #ifdef HAVE_LIBPCAP
    if (strlen(pcap_path) > 0) {
        graph = build_graph_from_pcap(pcap_path);
    } else {
        graph = build_graph_from_csv(csv_path);
    }
    #else
    graph = build_graph_from_csv(csv_path);
    #endif
    if (!graph) {
        printf("数据加载失败，程序退出！\n");
        return -1;
    }
    // 执行核心功能
    sort_all_node_traffic(graph);
    sort_https_node_traffic(graph);
    sort_unidirectional_node(graph);
    // 路径查找示例（可通过命令行参数修改）
    if (argc >= 4) {
        strcpy(start_ip, argv[2]);
        strcpy(end_ip, argv[3]);
        path_search_main(graph, start_ip, end_ip);
    }
    // 星型结构检测
    detect_star_structure(graph);
    // 安全规则检测示例（可通过命令行参数修改）
    if (argc >= 7) {
        strcpy(rule_ip, argv[4]);
        strcpy(rule_start, argv[5]);
        strcpy(rule_end, argv[6]);
        rule_allow = atoi(argv[7]) == 1;
        security_rule_check(graph, rule_ip, rule_start, rule_end, rule_allow);
    }
    // 释放资源
    free_graph(graph);
    printf("\n===== 分析完成 =====\n");
    return 0;
}