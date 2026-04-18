#202.114.0.250
#182.61.200.83
#218.106.117.231
#114.118.64.10
#218.106.117.236
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import subprocess
import os
import re
import networkx as nx
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import pandas as pd
# 新增导入：pyvis生成交互式HTML、webbrowser自动打开浏览器
from pyvis.network import Network
import webbrowser

# 全局配置
C_PROGRAM_PATH = "./output/network.exe"  # C程序编译后的路径，Windows为traffic_analyzer.exe
plt.rcParams["font.sans-serif"] = ["SimHei"]  # 解决中文显示
plt.rcParams["axes.unicode_minus"] = False
# 新增配置：生成的HTML拓扑图保存路径
TOPO_HTML_PATH = "./network_topology.html"

class TrafficAnalyzerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("网络流量分析与异常检测系统")
        self.root.geometry("1200x800")
        self.graph = nx.DiGraph()
        self.csv_path = tk.StringVar(value="network_data.csv")
        self.start_ip = tk.StringVar()
        self.end_ip = tk.StringVar()
        self.rule_ip = tk.StringVar()
        self.rule_start = tk.StringVar()
        self.rule_end = tk.StringVar()
        self.rule_type = tk.IntVar(value=0)  # 0-禁止，1-允许
        self._create_widgets()

    def _configure_styles(self):
        """配置ttk样式，美化界面"""
        # 创建样式对象
        style = ttk.Style()
        # 使用默认主题
        style.theme_use("clam")
        
    def _create_widgets(self):
        # 配置ttk样式，美化界面
        self._configure_styles()
        
        # 顶部配置区
        config_frame = ttk.LabelFrame(self.root, text="分析配置")
        config_frame.pack(fill=tk.X, padx=10, pady=5)
        # 数据文件选择
        ttk.Label(config_frame, text="数据文件：").grid(row=0, column=0, padx=5, pady=5, sticky=tk.W)
        ttk.Entry(config_frame, textvariable=self.csv_path, width=50).grid(row=0, column=1, padx=5, pady=5)
        ttk.Button(config_frame, text="浏览", command=self._select_file).grid(row=0, column=2, padx=5, pady=5)
        # 路径查找配置
        path_frame = ttk.LabelFrame(config_frame, text="路径查找")
        path_frame.grid(row=1, column=0, columnspan=3, padx=5, pady=5, sticky=tk.W)
        ttk.Label(path_frame, text="源IP：").grid(row=0, column=0, padx=5, pady=2)
        ttk.Entry(path_frame, textvariable=self.start_ip, width=18).grid(row=0, column=1, padx=5, pady=2)
        ttk.Label(path_frame, text="目的IP：").grid(row=0, column=2, padx=5, pady=2)
        ttk.Entry(path_frame, textvariable=self.end_ip, width=18).grid(row=0, column=3, padx=5, pady=2)
        # 安全规则配置
        rule_frame = ttk.LabelFrame(config_frame, text="安全规则")
        rule_frame.grid(row=2, column=0, columnspan=3, padx=5, pady=5, sticky=tk.W)
        ttk.Label(rule_frame, text="目标IP：").grid(row=0, column=0, padx=5, pady=2)
        ttk.Entry(rule_frame, textvariable=self.rule_ip, width=18).grid(row=0, column=1, padx=5, pady=2)
        ttk.Label(rule_frame, text="IP范围：").grid(row=0, column=2, padx=5, pady=2)
        ttk.Entry(rule_frame, textvariable=self.rule_start, width=15).grid(row=0, column=3, padx=2, pady=2)
        ttk.Label(rule_frame, text="-").grid(row=0, column=4, padx=2, pady=2)
        ttk.Entry(rule_frame, textvariable=self.rule_end, width=15).grid(row=0, column=5, padx=2, pady=2)
        ttk.Radiobutton(rule_frame, text="禁止访问", variable=self.rule_type, value=0).grid(row=0, column=6, padx=10, pady=2)
        ttk.Radiobutton(rule_frame, text="仅允许访问", variable=self.rule_type, value=1).grid(row=0, column=7, padx=10, pady=2)
        # 功能按钮区（新增了HTML拓扑图按钮）
        btn_frame = ttk.Frame(self.root)
        btn_frame.pack(fill=tk.X, padx=10, pady=5)
        ttk.Button(btn_frame, text="执行全量分析", command=self._run_full_analysis).pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_frame, text="生成静态拓扑图", command=self._draw_topology).pack(side=tk.LEFT, padx=5)
        # 新增按钮：生成交互式HTML拓扑图
        ttk.Button(btn_frame, text="生成交互式拓扑图(HTML)", command=self._generate_interactive_topology).pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_frame, text="清空结果", command=self._clear_result).pack(side=tk.LEFT, padx=5)
        # 结果展示区（分左右）
        result_frame = ttk.Frame(self.root)
        result_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        # 左侧使用Notebook标签页展示不同类型的结果
        self.result_notebook = ttk.Notebook(result_frame)
        self.result_notebook.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5)
        
        # 总流量分析标签页
        self.traffic_frame = ttk.Frame(self.result_notebook)
        self.result_notebook.add(self.traffic_frame, text="节点总流量")
        self._create_traffic_tab()
        
        # HTTPS流量分析标签页
        self.https_frame = ttk.Frame(self.result_notebook)
        self.result_notebook.add(self.https_frame, text="HTTPS流量")
        self._create_https_tab()
        
        # 单向流量分析标签页
        self.unidirectional_frame = ttk.Frame(self.result_notebook)
        self.result_notebook.add(self.unidirectional_frame, text="单向流量")
        self._create_unidirectional_tab()
        
        # 星型结构检测标签页
        self.star_frame = ttk.Frame(self.result_notebook)
        self.result_notebook.add(self.star_frame, text="星型结构")
        self._create_star_tab()
        
        # 原始输出标签页（保留原文本输出）
        self.raw_frame = ttk.Frame(self.result_notebook)
        self.result_notebook.add(self.raw_frame, text="原始输出")
        self._create_raw_tab()
        
        # 右侧拓扑图
        self.graph_frame = ttk.LabelFrame(result_frame, text="网络拓扑可视化")
        self.graph_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=5)
        self.fig, self.ax = plt.subplots(figsize=(6, 6), dpi=100)
        self.canvas = FigureCanvasTkAgg(self.fig, master=self.graph_frame)
        self.canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True)

        # 创建配置管理选项卡
        self._create_config_tabs()

    def _create_config_tabs(self):
        """创建配置管理选项卡（路径查找和安全规则）"""
        # 配置管理Notebook
        self.config_notebook = ttk.Notebook(self.root)
        self.config_notebook.pack(fill=tk.X, padx=10, pady=(0, 5), before=self.result_notebook)
        
        # 路径查找配置标签页
        self.path_frame = ttk.Frame(self.config_notebook)
        self.config_notebook.add(self.path_frame, text="路径查找配置")
        self._create_path_tab()
        
        # 安全规则配置标签页
        self.security_frame = ttk.Frame(self.config_notebook)
        self.config_notebook.add(self.security_frame, text="安全规则配置")
        self._create_security_tab()

    def _create_path_tab(self):
        """创建路径查找配置标签页"""
        # 路径查找配置
        path_config_frame = ttk.LabelFrame(self.path_frame, text="路径查找参数")
        path_config_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # 源IP
        ttk.Label(path_config_frame, text="源IP地址：").grid(row=0, column=0, padx=10, pady=10, sticky=tk.W)
        ttk.Entry(path_config_frame, textvariable=self.start_ip, width=25).grid(row=0, column=1, padx=10, pady=10, sticky=tk.W)
        
        # 目的IP
        ttk.Label(path_config_frame, text="目的IP地址：").grid(row=1, column=0, padx=10, pady=10, sticky=tk.W)
        ttk.Entry(path_config_frame, textvariable=self.end_ip, width=25).grid(row=1, column=1, padx=10, pady=10, sticky=tk.W)
        
        # 操作按钮
        btn_frame = ttk.Frame(path_config_frame)
        btn_frame.grid(row=2, column=0, columnspan=2, padx=10, pady=20)
        
        ttk.Button(btn_frame, text="查找路径", command=self._find_path).pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_frame, text="清空输入", command=self._clear_path_input).pack(side=tk.LEFT, padx=5)
        
        # 路径结果显示区域
        result_frame = ttk.LabelFrame(self.path_frame, text="路径查找结果")
        result_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))
        
        # 创建文本区域和滚动条
        text_frame = ttk.Frame(result_frame)
        text_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # 垂直滚动条
        y_scrollbar = ttk.Scrollbar(text_frame)
        y_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # 水平滚动条
        x_scrollbar = ttk.Scrollbar(text_frame, orient=tk.HORIZONTAL)
        x_scrollbar.pack(side=tk.BOTTOM, fill=tk.X)
        
        # 创建文本区域
        self.path_result_text = tk.Text(text_frame, wrap=tk.WORD, 
                                        yscrollcommand=y_scrollbar.set,
                                        xscrollcommand=x_scrollbar.set,
                                        font=("微软雅黑", 9),
                                        height=8)
        self.path_result_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        # 配置滚动条
        y_scrollbar.config(command=self.path_result_text.yview)
        x_scrollbar.config(command=self.path_result_text.xview)

    def _create_security_tab(self):
        """创建安全规则配置标签页"""
        # 安全规则配置
        rule_config_frame = ttk.LabelFrame(self.security_frame, text="安全规则参数")
        rule_config_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # 目标IP
        ttk.Label(rule_config_frame, text="目标IP地址：").grid(row=0, column=0, padx=10, pady=10, sticky=tk.W)
        ttk.Entry(rule_config_frame, textvariable=self.rule_ip, width=25).grid(row=0, column=1, padx=10, pady=10, sticky=tk.W)
        
        # IP范围
        ttk.Label(rule_config_frame, text="IP地址范围：").grid(row=1, column=0, padx=10, pady=10, sticky=tk.W)
        
        range_frame = ttk.Frame(rule_config_frame)
        range_frame.grid(row=1, column=1, padx=10, pady=10, sticky=tk.W)
        
        ttk.Entry(range_frame, textvariable=self.rule_start, width=12).pack(side=tk.LEFT)
        ttk.Label(range_frame, text="  -  ").pack(side=tk.LEFT)
        ttk.Entry(range_frame, textvariable=self.rule_end, width=12).pack(side=tk.LEFT)
        
        # 规则类型
        ttk.Label(rule_config_frame, text="规则类型：").grid(row=2, column=0, padx=10, pady=10, sticky=tk.W)
        
        type_frame = ttk.Frame(rule_config_frame)
        type_frame.grid(row=2, column=1, padx=10, pady=10, sticky=tk.W)
        
        ttk.Radiobutton(type_frame, text="禁止访问", variable=self.rule_type, value=0).pack(side=tk.LEFT, padx=5)
        ttk.Radiobutton(type_frame, text="仅允许访问", variable=self.rule_type, value=1).pack(side=tk.LEFT, padx=5)
        
        # 操作按钮
        btn_frame = ttk.Frame(rule_config_frame)
        btn_frame.grid(row=3, column=0, columnspan=2, padx=10, pady=20)
        
        ttk.Button(btn_frame, text="应用规则", command=self._apply_security_rule).pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_frame, text="清空输入", command=self._clear_rule_input).pack(side=tk.LEFT, padx=5)
        
        # 规则结果显示区域
        result_frame = ttk.LabelFrame(self.security_frame, text="安全规则应用结果")
        result_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))
        
        # 创建文本区域和滚动条
        text_frame = ttk.Frame(result_frame)
        text_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # 垂直滚动条
        y_scrollbar = ttk.Scrollbar(text_frame)
        y_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # 水平滚动条
        x_scrollbar = ttk.Scrollbar(text_frame, orient=tk.HORIZONTAL)
        x_scrollbar.pack(side=tk.BOTTOM, fill=tk.X)
        
        # 创建文本区域
        self.rule_result_text = tk.Text(text_frame, wrap=tk.WORD, 
                                        yscrollcommand=y_scrollbar.set,
                                        xscrollcommand=x_scrollbar.set,
                                        font=("微软雅黑", 9),
                                        height=8)
        self.rule_result_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        # 配置滚动条
        y_scrollbar.config(command=self.rule_result_text.yview)
        x_scrollbar.config(command=self.rule_result_text.xview)

    def _find_path(self):
        """执行路径查找"""
        if not self.start_ip.get() or not self.end_ip.get():
            messagebox.showwarning("警告", "请输入源IP和目的IP地址！")
            return
            
        if not os.path.exists(C_PROGRAM_PATH):
            messagebox.showerror("错误", f"C程序可执行文件不存在：{C_PROGRAM_PATH}")
            return
            
        csv_path = self.csv_path.get()
        if not os.path.exists(csv_path):
            messagebox.showerror("错误", f"数据文件不存在：{csv_path}")
            return
            
        # 构建命令行参数
        cmd = [C_PROGRAM_PATH, csv_path, self.start_ip.get(), self.end_ip.get()]
        
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=False,
                timeout=30
            )
            
            raw_bytes = result.stdout
            decoded_output = raw_bytes.decode('utf-8', errors='replace')
            
            # 提取仅路径查找相关部分并显示
            section = self._extract_section_text(decoded_output, "路径查找结果")
            self.path_result_text.delete(1.0, tk.END)
            self.path_result_text.insert(tk.END, section)
            
            if result.stderr:
                stderr_decoded = result.stderr.decode('utf-8', errors='ignore')
                self.path_result_text.insert(tk.END, f"\n===== 错误信息 =====\n{stderr_decoded}")
                
        except subprocess.TimeoutExpired:
            messagebox.showerror("错误", "程序执行超时！")
        except Exception as e:
            messagebox.showerror("错误", f"执行失败：{str(e)}")

    def _apply_security_rule(self):
        """应用安全规则"""
        if not self.rule_ip.get() or not self.rule_start.get() or not self.rule_end.get():
            messagebox.showwarning("警告", "请输入目标IP和IP范围！")
            return
            
        if not os.path.exists(C_PROGRAM_PATH):
            messagebox.showerror("错误", f"C程序可执行文件不存在：{C_PROGRAM_PATH}")
            return
            
        csv_path = self.csv_path.get()
        if not os.path.exists(csv_path):
            messagebox.showerror("错误", f"数据文件不存在：{csv_path}")
            return
            
        # 构建命令行参数
        cmd = [C_PROGRAM_PATH, csv_path, "", "", 
               self.rule_ip.get(), self.rule_start.get(), self.rule_end.get(), 
               str(self.rule_type.get())]
        
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=False,
                timeout=30
            )
            
            raw_bytes = result.stdout
            decoded_output = raw_bytes.decode('utf-8', errors='replace')
            
            # 提取仅安全规则相关部分并显示
            section = self._extract_section_text(decoded_output, "安全规则检测结果")
            self.rule_result_text.delete(1.0, tk.END)
            self.rule_result_text.insert(tk.END, section)
            
            if result.stderr:
                stderr_decoded = result.stderr.decode('utf-8', errors='ignore')
                self.rule_result_text.insert(tk.END, f"\n===== 错误信息 =====\n{stderr_decoded}")
                
        except subprocess.TimeoutExpired:
            messagebox.showerror("错误", "程序执行超时！")
        except Exception as e:
            messagebox.showerror("错误", f"执行失败：{str(e)}")

    def _clear_path_input(self):
        """清空路径查找输入"""
        self.start_ip.set("")
        self.end_ip.set("")
        self.path_result_text.delete(1.0, tk.END)

    def _clear_rule_input(self):
        """清空安全规则输入"""
        self.rule_ip.set("")
        self.rule_start.set("")
        self.rule_end.set("")
        self.rule_type.set(0)
        self.rule_result_text.delete(1.0, tk.END)

    def _extract_section_text(self, text, section_title):
        """从C程序输出中提取指定标题的区块内容，包含标题行。"""
        lines = text.splitlines(True)
        start_idx = -1
        for i, line in enumerate(lines):
            if section_title in line:
                start_idx = i
                break

        if start_idx == -1:
            return text

        end_idx = len(lines)
        for j in range(start_idx + 1, len(lines)):
            if "====================" in lines[j] and section_title not in lines[j]:
                end_idx = j
                break

        return ''.join(lines[start_idx:end_idx]).strip() + "\n"

    def _select_file(self):
        file_path = filedialog.askopenfilename(
            title="选择数据文件",
            filetypes=[("CSV文件", "*.csv"), ("PCAP文件", "*.pcap"), ("所有文件", "*.*")]
        )
        if file_path:
            self.csv_path.set(file_path)

    def _run_full_analysis(self):
        # 校验C程序是否存在
        if not os.path.exists(C_PROGRAM_PATH):
            messagebox.showerror("错误", f"C程序可执行文件不存在：{C_PROGRAM_PATH}\n请先编译C代码！")
            return
        # 校验文件路径
        csv_path = self.csv_path.get()
        if not os.path.exists(csv_path):
            messagebox.showerror("错误", f"数据文件不存在：{csv_path}")
            return
        # 构建命令行参数
        cmd = [C_PROGRAM_PATH, csv_path]
        if self.start_ip.get() and self.end_ip.get():
            cmd.append(self.start_ip.get())
            cmd.append(self.end_ip.get())
        else:
            cmd.extend(["", ""])
        if self.rule_ip.get() and self.rule_start.get() and self.rule_end.get():
            cmd.append(self.rule_ip.get())
            cmd.append(self.rule_start.get())
            cmd.append(self.rule_end.get())
            cmd.append(str(self.rule_type.get()))
        # 执行C程序 - 修复编码问题
        try:
            # C程序使用SetConsoleOutputCP(65001)输出UTF-8编码
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=False,  # 获取原始字节
                timeout=30
            )
            
            # 【关键修复】只使用utf-8解码，避免乱码
            raw_bytes = result.stdout
            decoded_output = raw_bytes.decode('utf-8', errors='replace')
            
            # 解析结果并更新UI
            if decoded_output:
                self._parse_and_display_results(decoded_output)
            
            if result.stderr:
                # 错误信息也使用utf-8解码
                stderr_decoded = result.stderr.decode('utf-8', errors='ignore')
                self.raw_text.insert(tk.END, f"\n===== 错误信息 =====\n{stderr_decoded}")
                    
        except subprocess.TimeoutExpired:
            messagebox.showerror("错误", "程序执行超时！")
        except Exception as e:
            messagebox.showerror("错误", f"执行失败：{str(e)}")

    def _draw_topology(self):
        # 读取CSV数据构建图
        csv_path = self.csv_path.get()
        if not os.path.exists(csv_path):
            messagebox.showerror("错误", "请先选择有效的CSV数据文件！")
            return
        try:
            # 清空画布
            self.ax.clear()
            self.graph.clear()
            # 读取CSV
            df = pd.read_csv(csv_path)
            # 取TOP50的会话，避免图过于密集
            df_top = df.head(50)
            # 添加节点和边
            for _, row in df_top.iterrows():
                src = row["Source"]
                dest = row["Destination"]
                self.graph.add_node(src)
                self.graph.add_node(dest)
                self.graph.add_edge(src, dest, weight=row["DataSize"])
            # 绘制拓扑图
            pos = nx.spring_layout(self.graph, k=2, iterations=50)
            nx.draw_networkx_nodes(self.graph, pos, ax=self.ax, node_size=300, node_color="skyblue")
            nx.draw_networkx_edges(self.graph, pos, ax=self.ax, arrowstyle="->", width=1, alpha=0.7)
            nx.draw_networkx_labels(self.graph, pos, ax=self.ax, font_size=8)
            self.ax.set_title("网络流量拓扑图", fontsize=12)
            self.ax.axis("off")
            self.canvas.draw()
        except Exception as e:
            messagebox.showerror("错误", f"拓扑图生成失败：{str(e)}")

    # 新增核心方法：生成交互式HTML拓扑图
    def _generate_interactive_topology(self):
        csv_path = self.csv_path.get()
        # 校验文件
        if not os.path.exists(csv_path):
            messagebox.showerror("错误", "请先选择有效的CSV数据文件！")
            return
        
        try:
            # 1. 读取CSV数据，统计节点流量
            df = pd.read_csv(csv_path)
            # 显示所有节点，不使用head限制
            df_top = df
            
            # 统计每个IP的总流量，用于动态调整节点大小
            src_traffic = df_top.groupby("Source")["DataSize"].sum().reset_index()
            dest_traffic = df_top.groupby("Destination")["DataSize"].sum().reset_index()
            src_traffic.columns = ["IP", "SendData"]
            dest_traffic.columns = ["IP", "RecvData"]
            # 合并收发流量
            traffic_stats = pd.merge(src_traffic, dest_traffic, on="IP", how="outer").fillna(0)
            traffic_stats["TotalData"] = traffic_stats["SendData"] + traffic_stats["RecvData"]
            # 转为字典，方便快速查询
            traffic_dict = traffic_stats.set_index("IP").to_dict("index")

            # 2. 初始化pyvis网络对象
            # 配置画布大小、启用物理引擎、有向图
            net = Network(
                height="1000px", 
                width="100%", 
                directed=True,  # 有向图，匹配你的业务场景
                bgcolor="#222222",  # 深色背景，节点更清晰
                font_color="white"
            )

            # 3. 添加节点：IP地址，大小按总流量动态缩放
            all_ips = pd.unique(df_top[["Source", "Destination"]].values.ravel("K"))
            for ip in all_ips:
                ip_data = traffic_dict.get(ip, {"TotalData": 0, "SendData": 0, "RecvData": 0})
                # 节点大小缩放：最小15，最大50，避免过大过小
                node_size = max(15, min(50, ip_data["TotalData"] / 10000))
                # 节点标题：悬停时显示详细信息
                node_title = f"""
                IP地址：{ip}
                总流量：{ip_data['TotalData']} 字节
                发送流量：{ip_data['SendData']} 字节
                接收流量：{ip_data['RecvData']} 字节
                """
                # 添加节点，区分客户端/服务端颜色：发送多的为橙色，接收多的为蓝色
                node_color = "#ff9900" if ip_data["SendData"] > ip_data["RecvData"] else "#3399ff"
                net.add_node(
                    ip, 
                    label=ip, 
                    size=node_size, 
                    title=node_title, 
                    color=node_color
                )

            # 4. 添加边：源IP->目的IP，粗细按数据量调整
            for _, row in df_top.iterrows():
                src = row["Source"]
                dest = row["Destination"]
                data_size = row["DataSize"]
                duration = row["Duration"]
                # 边的粗细缩放
                edge_width = max(1, min(10, data_size / 5000))
                # 边的标题：悬停显示详情
                edge_title = f"""
                源IP：{src}
                目的IP：{dest}
                流量大小：{data_size} 字节
                会话时长：{duration} 秒
                拥塞程度：{round(data_size / duration, 2)} 字节/秒
                """
                net.add_edge(
                    src, 
                    dest, 
                    width=edge_width, 
                    title=edge_title,
                    arrows="to",  # 显示箭头，匹配有向图
                    color="#999999"
                )

            # 5. 配置物理引擎：核心！解决节点重叠、布局混乱问题
            # forceAtlas2Based算法是网络拓扑图最优布局算法，自动散开节点，无重叠
            net.set_options("""
            {
              "physics": {
                "forceAtlas2Based": {
                  "gravitationalConstant": -80,
                  "centralGravity": 0.005,
                  "springLength": 250,
                  "springConstant": 0.05,
                  "damping": 0.8
                },
                "maxVelocity": 30,
                "solver": "forceAtlas2Based",
                "timestep": 0.35,
                "stabilization": {
                  "enabled": true,
                  "iterations": 200,
                  "updateInterval": 25
                }
              },
              "interaction": {
                "hover": true,
                "tooltipDelay": 100,
                "zoomView": true,
                "dragView": true,
                "dragNodes": true
              }
            }
            """)

            # 6. 生成HTML文件
            net.write_html(TOPO_HTML_PATH)
            # 使用raw_text而不是result_text
            self.raw_text.insert(tk.END, f"\n===== 交互式拓扑图生成成功 =====\n文件路径：{os.path.abspath(TOPO_HTML_PATH)}\n已自动打开浏览器\n")
            
            # 7. 自动调用默认浏览器打开HTML文件
            webbrowser.open(f"file://{os.path.abspath(TOPO_HTML_PATH)}")

        except Exception as e:
            messagebox.showerror("错误", f"交互式拓扑图生成失败：{str(e)}")

    def _clear_result(self):
        # 清空所有标签页的数据
        for tree in [self.traffic_tree, self.https_tree, self.unidirectional_tree]:
            if tree:
                for item in tree.get_children():
                    tree.delete(item)
        if hasattr(self, 'star_text'):
            self.star_text.delete(1.0, tk.END)
        if hasattr(self, 'raw_text'):
            self.raw_text.delete(1.0, tk.END)
        self.ax.clear()
        self.ax.axis("off")
        self.canvas.draw()

    def _create_traffic_tab(self):
        """创建节点总流量分析的树状视图"""
        # 创建Treeview和滚动条
        tree_frame = ttk.Frame(self.traffic_frame)
        tree_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # 创建水平滚动条
        x_scrollbar = ttk.Scrollbar(tree_frame, orient=tk.HORIZONTAL)
        x_scrollbar.pack(side=tk.BOTTOM, fill=tk.X)
        
        # 创建垂直滚动条
        y_scrollbar = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL)
        y_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # 创建Treeview
        columns = ("排名", "IP地址", "总流量(字节)", "发送占比")
        self.traffic_tree = ttk.Treeview(tree_frame, columns=columns, show="headings",
                                         yscrollcommand=y_scrollbar.set,
                                         xscrollcommand=x_scrollbar.set)
        
        # 配置列
        column_widths = [60, 150, 120, 80]
        for col, width in zip(columns, column_widths):
            self.traffic_tree.heading(col, text=col)
            self.traffic_tree.column(col, width=width, anchor="center")
        
        self.traffic_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        # 配置滚动条
        y_scrollbar.config(command=self.traffic_tree.yview)
        x_scrollbar.config(command=self.traffic_tree.xview)
        
        # 添加标签显示说明
        label = ttk.Label(self.traffic_frame, text="节点总流量TOP20（按总流量降序排序）", 
                          font=("微软雅黑", 10, "bold"))
        label.pack(pady=(5, 0))

    def _create_https_tab(self):
        """创建HTTPS流量分析的树状视图"""
        # 创建Treeview和滚动条
        tree_frame = ttk.Frame(self.https_frame)
        tree_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # 创建水平滚动条
        x_scrollbar = ttk.Scrollbar(tree_frame, orient=tk.HORIZONTAL)
        x_scrollbar.pack(side=tk.BOTTOM, fill=tk.X)
        
        # 创建垂直滚动条
        y_scrollbar = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL)
        y_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # 创建Treeview
        columns = ("排名", "IP地址", "HTTPS总流量(字节)")
        self.https_tree = ttk.Treeview(tree_frame, columns=columns, show="headings",
                                       yscrollcommand=y_scrollbar.set,
                                       xscrollcommand=x_scrollbar.set)
        
        # 配置列
        column_widths = [60, 150, 150]
        for col, width in zip(columns, column_widths):
            self.https_tree.heading(col, text=col)
            self.https_tree.column(col, width=width, anchor="center")
        
        self.https_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        # 配置滚动条
        y_scrollbar.config(command=self.https_tree.yview)
        x_scrollbar.config(command=self.https_tree.xview)
        
        # 添加标签显示说明
        label = ttk.Label(self.https_frame, text="HTTPS节点流量TOP20（TCP协议目的端口443）", 
                          font=("微软雅黑", 10, "bold"))
        label.pack(pady=(5, 0))

    def _create_unidirectional_tab(self):
        """创建单向流量分析的树状视图"""
        # 创建Treeview和滚动条
        tree_frame = ttk.Frame(self.unidirectional_frame)
        tree_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # 创建水平滚动条
        x_scrollbar = ttk.Scrollbar(tree_frame, orient=tk.HORIZONTAL)
        x_scrollbar.pack(side=tk.BOTTOM, fill=tk.X)
        
        # 创建垂直滚动条
        y_scrollbar = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL)
        y_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # 创建Treeview
        columns = ("排名", "IP地址", "总流量(字节)", "发送占比")
        self.unidirectional_tree = ttk.Treeview(tree_frame, columns=columns, show="headings",
                                               yscrollcommand=y_scrollbar.set,
                                               xscrollcommand=x_scrollbar.set)
        
        # 配置列
        column_widths = [60, 150, 120, 80]
        for col, width in zip(columns, column_widths):
            self.unidirectional_tree.heading(col, text=col)
            self.unidirectional_tree.column(col, width=width, anchor="center")
        
        self.unidirectional_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        # 配置滚动条
        y_scrollbar.config(command=self.unidirectional_tree.yview)
        x_scrollbar.config(command=self.unidirectional_tree.xview)
        
        # 添加标签显示说明
        label = ttk.Label(self.unidirectional_frame, text="单向流量占比>80%的节点（发送流量占比较高）", 
                          font=("微软雅黑", 10, "bold"))
        label.pack(pady=(5, 0))

    def _create_star_tab(self):
        """创建星型结构检测的文本区域"""
        # 创建文本区域和滚动条
        text_frame = ttk.Frame(self.star_frame)
        text_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # 创建垂直滚动条
        y_scrollbar = ttk.Scrollbar(text_frame)
        y_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # 创建水平滚动条
        x_scrollbar = ttk.Scrollbar(text_frame, orient=tk.HORIZONTAL)
        x_scrollbar.pack(side=tk.BOTTOM, fill=tk.X)
        
        # 创建文本区域
        self.star_text = tk.Text(text_frame, wrap=tk.WORD, 
                                 yscrollcommand=y_scrollbar.set,
                                 xscrollcommand=x_scrollbar.set,
                                 font=("微软雅黑", 9))
        self.star_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        # 配置滚动条
        y_scrollbar.config(command=self.star_text.yview)
        x_scrollbar.config(command=self.star_text.xview)
        
        # 添加标签显示说明
        label = ttk.Label(self.star_frame, text="星型结构检测结果（中心节点连接≥20个仅与其通信的边缘节点）", 
                          font=("微软雅黑", 10, "bold"))
        label.pack(pady=(5, 0))

    def _create_raw_tab(self):
        """创建原始输出的文本区域"""
        # 创建文本区域和滚动条
        text_frame = ttk.Frame(self.raw_frame)
        text_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # 创建垂直滚动条
        y_scrollbar = ttk.Scrollbar(text_frame)
        y_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # 创建水平滚动条
        x_scrollbar = ttk.Scrollbar(text_frame, orient=tk.HORIZONTAL)
        x_scrollbar.pack(side=tk.BOTTOM, fill=tk.X)
        
        # 创建文本区域
        self.raw_text = tk.Text(text_frame, wrap=tk.WORD, 
                                yscrollcommand=y_scrollbar.set,
                                xscrollcommand=x_scrollbar.set,
                                font=("微软雅黑", 9))
        self.raw_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        # 配置滚动条
        y_scrollbar.config(command=self.raw_text.yview)
        x_scrollbar.config(command=self.raw_text.xview)
        
        # 添加标签显示说明
        label = ttk.Label(self.raw_frame, text="C程序原始输出", 
                          font=("微软雅黑", 10, "bold"))
        label.pack(pady=(5, 0))

    def _parse_and_display_results(self, output_text):
        """解析C程序输出并更新各个标签页 - 简化版本，只保留原始输出"""
        # 清空之前的数据
        for tree in [self.traffic_tree, self.https_tree, self.unidirectional_tree]:
            if tree:
                for item in tree.get_children():
                    tree.delete(item)
        
        if hasattr(self, 'star_text'):
            self.star_text.delete(1.0, tk.END)
        
        # 分割输出为不同的部分
        lines = output_text.split('\n')
        
        # 状态标志
        in_traffic_section = False
        in_https_section = False
        in_unidirectional_section = False
        in_star_section = False
        
        traffic_data = []
        https_data = []
        unidirectional_data = []
        star_content = ""
        
        # 用于构建修改后的原始输出
        modified_lines = []
        unidirectional_start_idx = -1
        unidirectional_data_lines = []
        
        # 使用更精确的部分检测逻辑
        for i, line in enumerate(lines):
            line = line.rstrip()
            modified_lines.append(line)  # 先添加所有行，后续修改单向部分
            
            # 检测部分开始
            if "节点总流量排序（TOP20）" in line:
                in_traffic_section = True
                in_https_section = False
                in_unidirectional_section = False
                in_star_section = False
                continue
            elif "HTTPS节点流量排序（TOP20）" in line:
                in_traffic_section = False
                in_https_section = True
                in_unidirectional_section = False
                in_star_section = False
                continue
            elif "单向流量占比>80%的节点排序" in line:
                in_traffic_section = False
                in_https_section = False
                in_unidirectional_section = True
                in_star_section = False
                unidirectional_start_idx = i  # 记录单向部分开始行
                unidirectional_data_lines = []  # 重置数据行
                continue
            elif "星型结构检测结果" in line:
                in_traffic_section = False
                in_https_section = False
                in_unidirectional_section = False
                in_star_section = True
                continue
            
            # 检测部分结束 - 对于星型结构，我们使用更精确的结束条件
            if line.startswith("====="):
                if not any(keyword in line for keyword in ["节点总流量", "HTTPS节点流量", "单向流量", "星型结构"]):
                    in_traffic_section = False
                    in_https_section = False
                    in_unidirectional_section = False
                    in_star_section = False
                elif "星型结构" in line and in_star_section:
                    # 星型结构标题行，已经处理过，跳过
                    pass
            
            # 跳过空行和分隔线（但对星型结构部分放宽限制）
            if in_star_section:
                # 对于星型结构，我们只跳过完全空的行，保留所有内容
                if not line.strip():
                    continue
            else:
                # 对于其他部分，按原逻辑跳过
                if not line.strip() or line.startswith("----") or line.startswith("====") or line.startswith("排名"):
                    continue
            
            # 处理数据行
            if in_traffic_section:
                # 总流量部分：排名 IP地址 总流量 发送占比
                # 示例: "1       183.94.22.88            12233507                1.54%"
                match = re.match(r'^(\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+)\s+([\d\.]+%?)', line.strip())
                if match:
                    rank = match.group(1)
                    ip = match.group(2)
                    total_data = match.group(3)
                    send_ratio = match.group(4).replace('%', '')
                    traffic_data.append((rank, ip, total_data, send_ratio))
            
            elif in_https_section:
                # HTTPS部分：排名 IP地址 HTTPS总流量
                # 示例: "1       183.94.22.88            12233507"
                match = re.match(r'^(\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+)', line.strip())
                if match:
                    rank = match.group(1)
                    ip = match.group(2)
                    https_data_val = match.group(3)
                    https_data.append((rank, ip, https_data_val))
            
            elif in_unidirectional_section:
                # 单向流量部分：排名 IP地址 总流量 发送占比
                # 示例: "1       116.153.60.140          12187055                98.46%"
                match = re.match(r'^(\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+)\s+([\d\.]+%?)', line.strip())
                if match:
                    rank = match.group(1)
                    ip = match.group(2)
                    total_data = match.group(3)
                    send_ratio = match.group(4).replace('%', '')
                    unidirectional_data.append((rank, ip, total_data, send_ratio))
                    unidirectional_data_lines.append(line)  # 记录数据行用于修改原始输出
            
            elif in_star_section:
                # 星型结构内容 - 包含中心节点信息
                # 收集所有行，直到遇到下一个部分或结束
                if line.strip() and not line.startswith("共检测到"):
                    star_content += line + '\n'
        
        # 修改原始输出：单向流量部分只保留TOP20
        if unidirectional_start_idx >= 0 and unidirectional_data_lines:
            # 找到单向部分的结束位置（下一个=====行）
            unidirectional_end_idx = unidirectional_start_idx
            for j in range(unidirectional_start_idx + 1, len(modified_lines)):
                if modified_lines[j].startswith("=====") and "单向流量" not in modified_lines[j]:
                    unidirectional_end_idx = j
                    break
            
            # 构建修改后的行：保留标题和表头，只保留前20个数据行
            new_unidirectional_lines = []
            # 添加标题
            new_unidirectional_lines.append(modified_lines[unidirectional_start_idx])
            # 添加表头（通常是下一行）
            if unidirectional_start_idx + 1 < len(modified_lines):
                new_unidirectional_lines.append(modified_lines[unidirectional_start_idx + 1])
            # 添加前20个数据行
            for k, data_line in enumerate(unidirectional_data_lines[:20]):
                new_unidirectional_lines.append(data_line)
            # 添加结束分隔符
            if unidirectional_end_idx < len(modified_lines):
                new_unidirectional_lines.append(modified_lines[unidirectional_end_idx])
            
            # 替换原始输出中的单向部分
            modified_lines[unidirectional_start_idx:unidirectional_end_idx + 1] = new_unidirectional_lines
        
        # 构建修改后的输出文本
        modified_output = '\n'.join(modified_lines)
        
        # 在原始输出中显示修改后的输出
        self.raw_text.delete(1.0, tk.END)
        self.raw_text.insert(tk.END, modified_output)
        
        # 更新UI - 只更新前20行
        for item in traffic_data[:20]:
            self.traffic_tree.insert("", tk.END, values=item)
        
        for item in https_data[:20]:
            self.https_tree.insert("", tk.END, values=item)
        
        for item in unidirectional_data[:20]:
            self.unidirectional_tree.insert("", tk.END, values=item)
        
        if star_content:
            self.star_text.insert(tk.END, star_content)
            self.star_text.see(tk.END)
    
    def _update_traffic_tab(self, data):
        """更新总流量标签页"""
        for item in data:
            self.traffic_tree.insert("", tk.END, values=item)
    
    def _update_https_tab(self, data):
        """更新HTTPS流量标签页"""
        for item in data:
            self.https_tree.insert("", tk.END, values=item)
    
    def _update_unidirectional_tab(self, data):
        """更新单向流量标签页"""
        for item in data:
            self.unidirectional_tree.insert("", tk.END, values=item)
    
    def _update_star_tab(self, content):
        """更新星型结构标签页"""
        if content:
            self.star_text.insert(tk.END, content)
            self.star_text.see(tk.END)

if __name__ == "__main__":
    root = tk.Tk()
    app = TrafficAnalyzerApp(root)
    root.mainloop()