# ===== VKS ULTIMATE IPS CLEAN FINAL =====
import sys, subprocess, time, requests, os, json
from collections import defaultdict, deque

from PyQt5.QtWidgets import *
from PyQt5.QtCore import QThread, pyqtSignal, QUrl
from PyQt5.QtGui import QColor
from PyQt5.QtWebEngineWidgets import QWebEngineView

from matplotlib.backends.backend_qt5agg import FigureCanvasQTAgg as FigureCanvas
from matplotlib.figure import Figure
import folium

# ===== CONFIG =====
THRESHOLD = 3
WINDOW_SEC = 60
BAN_SECONDS = 3600
DB_FILE = "vks_db.json"

# ⚠️ PUT YOUR KEYS HERE
ABUSE_API_KEY = "347cb7b196a9d949ce377721bb442d700401cd2e96b54dfa56e1a3825442bf349b5dc3541194e432"
TELEGRAM_TOKEN = "8322720029:AAF_RIMhRQWVwhv1alU7Kx32_jFB-Jx7zuI"
CHAT_ID = "470674663"

# ===== HELPERS =====
def send_alert(msg):
    try:
        requests.get(
            f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage",
            params={"chat_id": CHAT_ID, "text": msg},
            timeout=3
        )
    except:
        pass

def save_db(entry):
    data = []
    if os.path.exists(DB_FILE):
        data = json.load(open(DB_FILE))
    data.append(entry)
    json.dump(data, open(DB_FILE,"w"), indent=2)

def check_abuse(ip):
    try:
        url="https://api.abuseipdb.com/api/v2/check"
        headers={"Key":ABUSE_API_KEY,"Accept":"application/json"}
        res=requests.get(url,headers=headers,params={"ipAddress":ip},timeout=5).json()
        return res["data"]["abuseConfidenceScore"]
    except:
        return 0


# ===== THREAD =====
class MonitorThread(QThread):
    log_signal = pyqtSignal(str,str)
    block_signal = pyqtSignal(str)
    success_signal = pyqtSignal(str)
    metric_signal = pyqtSignal(int,int,int)

    def __init__(self):
        super().__init__()
        self.running=False
        self.ip_events=defaultdict(deque)
        self.user_events=defaultdict(deque)
        self.global_events=deque()
        self.subnet_count=defaultdict(int)
        self.blocked={}
        self.total_attempts=0

    def run(self):
        self.running=True

        while self.running:
            try:
                fail_cmd=["wevtutil","qe","Security","/q:*[System[(EventID=4625)]]","/c:5","/rd:true","/f:text"]
                success_cmd=["wevtutil","qe","Security","/q:*[System[(EventID=4624)]]","/c:5","/rd:true","/f:text"]
                restart_cmd=["wevtutil","qe","System","/q:*[System[(EventID=6005 or EventID=6006)]]","/c:2","/rd:true","/f:text"]

                fail_out=subprocess.check_output(fail_cmd).decode(errors="ignore")
                success_out=subprocess.check_output(success_cmd).decode(errors="ignore")
                restart_out=subprocess.check_output(restart_cmd).decode(errors="ignore")

                now=time.time()

                # ===== FAILED LOGIN =====
                for block in fail_out.split("Event ID:"):
                    if "4625" in block:
                        try:
                            ip=block.split("Source Network Address:")[1].split()[0]
                        except:
                            continue

                        if ip in ["-","127.0.0.1"]:
                            continue

                        username=None
                        if "Account Name:" in block:
                            try:
                                username=block.split("Account Name:")[1].split()[0]
                            except:
                                pass

                        self.total_attempts+=1
                        self.ip_events[ip].append(now)
                        self.global_events.append(now)

                        while self.ip_events[ip] and now-self.ip_events[ip][0]>WINDOW_SEC:
                            self.ip_events[ip].popleft()

                        while self.global_events and now-self.global_events[0]>WINDOW_SEC:
                            self.global_events.popleft()

                        count=len(self.ip_events[ip])
                        velocity=count/WINDOW_SEC
                        score=min(count*10+velocity*30,100)

                        self.log_signal.emit(f"[ATTACK] {ip} score={int(score)}","yellow")

                        if username:
                            self.user_events[username].append(now)
                            while self.user_events[username] and now-self.user_events[username][0]>WINDOW_SEC:
                                self.user_events[username].popleft()

                            if len(self.user_events[username])>=5:
                                self.log_signal.emit(f"[USER BRUTE] {username}","red")
                                send_alert(f"User brute: {username}")
                                self.block_signal.emit(ip)

                        subnet=".".join(ip.split(".")[:3])+".0/24"
                        self.subnet_count[subnet]+=1

                        if self.subnet_count[subnet]>5:
                            subprocess.call(
                                f'netsh advfirewall firewall add rule name="Block_{subnet}" dir=in action=block remoteip={subnet}',
                                shell=True
                            )

                        abuse_score=check_abuse(ip)
                        if abuse_score>70:
                            self.log_signal.emit(f"[THREAT INTEL] {ip} score={abuse_score}","red")
                            send_alert(f"Malicious IP {ip}")
                            self.block_signal.emit(ip)

                        if score>50 and ip not in self.blocked:
                            self.block_signal.emit(ip)
                            self.blocked[ip]=now+BAN_SECONDS

                # ===== SUCCESS LOGIN =====
                for block in success_out.split("Event ID:"):
                    if "4624" in block:
                        try:
                            ip=block.split("Source Network Address:")[1].split()[0]
                            if ip not in ["-","127.0.0.1"]:
                                self.success_signal.emit(ip)
                        except:
                            pass

                # ===== RESTART =====
                if "6005" in restart_out or "6006" in restart_out:
                    self.log_signal.emit("[SYSTEM RESTART]","cyan")

                # ===== DISTRIBUTED =====
                if len(self.global_events)>20:
                    self.log_signal.emit("[DISTRIBUTED ATTACK]","red")
                    send_alert("Distributed attack detected")
                    for ip in list(self.ip_events.keys()):
                        self.block_signal.emit(ip)

                # ===== UNBLOCK =====
                for ip in list(self.blocked.keys()):
                    if time.time()>self.blocked[ip]:
                        subprocess.call(f'netsh advfirewall firewall delete rule name="Block_{ip}"',shell=True)
                        del self.blocked[ip]
                        self.log_signal.emit(f"[UNBLOCKED] {ip}","cyan")

                self.metric_signal.emit(self.total_attempts,len(self.blocked),len(self.ip_events))

            except Exception as e:
                self.log_signal.emit(f"[ERROR] {e}","red")

            self.sleep(5)

    def stop(self):
        self.running=False


# ===== UI =====
class VKSGuard(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("🔥 VKS Ultimate IPS")
        self.setGeometry(200,200,1300,800)

        self.blocked=set()
        self.series=[]
        self.geo_cache={}

        layout=QVBoxLayout(self)
        self.tabs=QTabWidget()
        layout.addWidget(self.tabs)

        # Tabs style
        self.tabs.setStyleSheet("""
        QTabBar::tab {
            background: #1f1f1f;
            color: #aaa;
            padding: 10px;
        }
        QTabBar::tab:selected {
            background: #00bcd4;
            color: black;
        }
        """)

        # Dashboard
        dash=QWidget()
        dl=QVBoxLayout(dash)

        self.status=QLabel("STOPPED")
        self.metrics=QLabel("Metrics")

        dl.addWidget(self.status)
        dl.addWidget(self.metrics)

        btns=QHBoxLayout()
        self.start_btn=QPushButton("START")
        self.stop_btn=QPushButton("STOP")
        btns.addWidget(self.start_btn)
        btns.addWidget(self.stop_btn)
        dl.addLayout(btns)

        self.logs=QTextEdit()
        dl.addWidget(self.logs,3)

        self.table=QTableWidget(0,2)
        self.table.setHorizontalHeaderLabels(["IP","Status"])
        dl.addWidget(self.table,2)

        self.tabs.addTab(dash,"Dashboard")

        # Graph
        graph=QWidget()
        gl=QVBoxLayout(graph)
        self.fig=Figure()
        self.canvas=FigureCanvas(self.fig)
        gl.addWidget(self.canvas)
        self.tabs.addTab(graph,"Graph")

        # Map
        mapw=QWidget()
        ml=QVBoxLayout(mapw)
        self.map_view=QWebEngineView()
        ml.addWidget(self.map_view)
        self.tabs.addTab(mapw,"Geo Map")

        # Thread
        self.thread=MonitorThread()
        self.thread.log_signal.connect(self.log)
        self.thread.block_signal.connect(self.block_ip)
        self.thread.success_signal.connect(self.success_login)
        self.thread.metric_signal.connect(self.update_metrics)

        self.start_btn.clicked.connect(self.start)
        self.stop_btn.clicked.connect(self.stop)

    def log(self,msg,color="white"):
        self.logs.setTextColor(QColor(color))
        self.logs.append(msg)

    def success_login(self,ip):
        self.log(f"[SUCCESS] {ip}","green")
        save_db({"type":"success","ip":ip})

    def update_metrics(self,a,b,c):
        self.metrics.setText(f"Attempts:{a} Blocked:{b}")
        self.series.append(a)
        if len(self.series)>20:self.series.pop(0)
        self.fig.clear()
        ax=self.fig.add_subplot(111)
        ax.plot(self.series)
        self.canvas.draw()

    def block_ip(self,ip):
        subprocess.call(f'netsh advfirewall firewall add rule name="Block_{ip}" dir=in action=block remoteip={ip}',shell=True)
        self.blocked.add(ip)
        self.log(f"[BLOCKED] {ip}","red")
        save_db({"type":"blocked","ip":ip})

        row=self.table.rowCount()
        self.table.insertRow(row)
        self.table.setItem(row,0,QTableWidgetItem(ip))
        self.table.setItem(row,1,QTableWidgetItem("Blocked"))

    def start(self):
        self.status.setText("RUNNING")
        self.thread.start()

    def stop(self):
        self.status.setText("STOPPED")
        self.thread.stop()


if __name__=="__main__":
    app=QApplication(sys.argv)
    w=VKSGuard()
    w.show()
    sys.exit(app.exec_())