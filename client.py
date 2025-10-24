from tkinter import *
import socket
import time
from tkinter import messagebox
from threading import Thread
import re
import os
from tkinter import filedialog
from pathlib import Path

class Client:
    """创建客户端的模板类"""
    def __init__(self):
        print("初始化tcp多人聊天室客户端")
        self.server_ip ='127.0.0.1'
        self.server_port = 8888
        self.client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.client_socket.connect((self.server_ip, self.server_port))

    def send_login_info(self, username, password):
        """
        发送登录用户的用户名和密码给服务器验证，并return验证结果
        :param username: 待验证的用户名
        :param password: 待验证的密码
        :return: 验证结果
        """
        # 告诉服务器本次请求的类型，"1" 是验证登录
        self.client_socket.sendall("1".encode("utf-8"))

        # 将用户名和密码按照一定规律组合后一起发送给服务器
        username_psw = username + "#!#!" + password
        self.client_socket.sendall(username_psw.encode("utf-8"))

        # 获取服务器的返回值，"1"代表通过，"0"代表不通过，再放回True or False
        check_result = self.client_socket.recv(1024).decode("utf-8")
        return check_result

    def send_register_info(self, username, password, confirm):
        """
        发送用户注册的用户名和密码给服务器，并返回注册结果
        :param username: 待注册的用户名
        :param password: 待注册的密码
        :param confirm: 确认密码
        :return: 注册结果
        """
        # 判断两次输入的密码是否一致
        if not password == confirm:
            return "密码不一致，请重新输入！"
        # 告诉服务器本次请求类型，"2" 是注册用户
        self.client_socket.sendall("2".encode("utf-8"))

        # 将用户名和密码按一定规律组装后发送给服务器
        username_psw = username + "#!#!" + password
        self.client_socket.sendall(username_psw.encode("utf-8"))

        # 获取服务器返回的结果
        check_result = self.client_socket.recv(1024).decode("utf-8")
        return check_result

    def send_msg(self, content):
        """
        向服务器发送数据
        :param content: 待发送的内容
        """
        # 告诉服务器本次请求类型，"3" 是发送消息
        self.client_socket.sendall("3".encode("utf-8"))
        self.client_socket.sendall(content.encode("utf-8"))

    def send_file(self, file_path, username:str, update_progress:None):
        """
        向服务器发送文件
        :param file_path: 文件路径
        """
        try:
            # 告诉服务器本次请求类型，"4" 是发送文件
            upload_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            upload_socket.connect((self.server_ip, self.server_port))
            upload_socket.sendall("4".encode("utf-8"))
            upload_socket.recv(1024)
            
            # 发送文件名
            file_name = os.path.basename(file_path)+"#!#!"
            file_size = str(os.path.getsize(file_path))+"#!#!"
            file_metadata = file_name+file_size+username+"#!#!ready?"
            upload_socket.sendall(file_metadata.encode("utf-8"))
            upload_socket.recv(1024)
            
            # 发送文件内容
            with open(file_path, 'rb') as file:
                while True:
                    data = file.read(1024)
                    if not data:
                        break
                    upload_socket.sendall(data)
            while True:
                percent = int(upload_socket.recv(1024).decode("utf-8").split("#!")[-1])
                if update_progress:
                    update_progress(percent)
                if percent==100:
                    break
            # server_status = self.client_socket.recv(1024).decode("utf-8").split(":")
            # if server_status[0]=="failure":
            #     raise ValueError(server_status[1])

            print(f"File {file_name} sent successfully")
            return True
            
        except Exception as e:
            print(f"Error sending file: {e}")
            return False
        finally:
            upload_socket.close()
    
    def send_filelists_request(self):
        try:
            self.client_socket.sendall("5".encode("utf-8"))
        except Exception as e:
            print(f"Error sending filelists request: {e}")

    def send_download_request(self, file_name, save_path, update_progress=None):
        """
        发送文件下载请求
        :param file_name: 要下载的文件名
        """
        try:
            # 告诉服务器本次请求类型，"6" 是文件下载
            download_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            download_socket.connect((self.server_ip, self.server_port))
            download_socket.sendall("6".encode("utf-8"))
            
            # 发送要下载的文件名
            download_socket.sendall(file_name.encode("utf-8"))
            download_socket.recv(1024)
            self.__recv_file(download_socket, save_path, update_progress)
            
            return True
        except Exception as e:
            print(f"Error sending download request: {e}")
            return False
        finally:
            download_socket.close()

    def recv_data(self, size=1024):
        """
        客户端向服务器接收数据
        :return: 接收到的数据
        """
        return self.client_socket.recv(size).decode("utf-8")

    def __recv_file(self, download_socket:socket.socket, save_path, update_progress=None):
        """
        接收文件
        :param save_path: 保存路径
        :return: 是否接收成功
        """
        try:
            download_socket.sendall("OK".encode("utf-8"))
            file_meta_data = bytes()
            while True:
                data = download_socket.recv(1024)
                file_meta_data += data
                meta_data = file_meta_data.split("#!#!".encode("utf-8"))
                if len(meta_data)>2:
                    break
            file_name = meta_data[0].decode("utf-8")
            print(f"接收文件: {file_name}")

            file_size = int(meta_data[1].decode("utf-8"))
            print(f"文件大小: {file_size} bytes")
            download_socket.sendall("OK".encode("utf-8"))

            file_data = bytes()
            percent=0
            if update_progress:
                update_progress(percent)
            while True:
                data = download_socket.recv(1024)
                file_data += data
                percent = int(len(file_data)/file_size*100)
                if update_progress:
                    update_progress(percent)
                if file_size - len(file_data) <1024:
                    file_data += download_socket.recv(file_size-len(file_data))
                    break
            if update_progress:
                update_progress(100)
            
            # 确保data目录存在
            os.makedirs(save_path, exist_ok=True)
            
            # 接收文件内容并保存
            with open(os.path.join(save_path, file_name), 'wb') as file:
                file.write(file_data)
            return True
        except Exception as e:
            print(f"Error receiving file: {e}")
            return False

    def close(self):
        """
        关闭客户端与服务器连接的套接字
        """
        self.client_socket.close()


class LoginPanel:
    """登录界面模板类，只需另外传入其他对象的方法"""
    def __init__(self):
        self.login_frame = Tk()
        self.username = None
        self.password = None

    def set_panel_position(self):
        """
        设置登陆界面在屏幕中的位置和大小
        """
        screen_width = self.login_frame.winfo_screenwidth()    # 获取屏幕宽度
        screen_height = self.login_frame.winfo_screenheight()  # 获取屏幕高度
        width = 400
        height = 300
        gm_str = "%dx%d+%d+%d" % (width, height, (screen_width - width) / 2,
                                  (screen_height - 1.2 * height) / 2)
        self.login_frame.geometry(gm_str)

    def config_for_reg_panel(self):
        """
        给登陆界面设置其他配置
        """
        self.login_frame.configure(background="lightblue")
        self.login_frame.resizable(width=False, height=False)  # 设置界面大小可调
        self.login_frame.title("Login")

    def set_title(self):
        """
        放置界面标题
        """
        title_lable = Label(self.login_frame, text="MyChat - Login", font=("Microsoft Yahei", 16),
                            fg="black", bg="lightblue")
        title_lable.pack(ipady=10, fill=X)

    def set_form(self):
        """
        放置登陆表单
        """
        # 1、创建框架
        form_frame = Frame(self.login_frame, bg="lightblue")
        form_frame.pack(fill=X, padx=20, pady=10)

        # 2、添加用户名、密码标签，并设置字体、背景色、前景色并用grid布局
        Label(form_frame, text="username：", font=("Microsoft Yahei", 12), bg="lightblue", fg="black").grid(row=0, column=3, pady=20)
        Label(form_frame, text="password：", font=("Microsoft Yahei", 12), bg="lightblue", fg="black").grid(row=1, column=3, pady=20)

        # 3、设置输入框，储存用户输入的用户名和密码
        self.username = StringVar()
        self.password = StringVar()
        Entry(form_frame, textvariable=self.username, bg="#e3e3e3", width=30).grid(row=0, column=4, ipady=1)
        Entry(form_frame, textvariable=self.password, show="*", bg="#e3e3e3", width=30).grid(row=1, column=4, ipady=1)

    def set_btn(self):
        """
        放置注册和登陆按钮
        """
        btn_frame = Frame(self.login_frame, bg="lightblue")
        btn_reg = Button(btn_frame, text="Register", bg="lightblue", fg="black", width=15,
                              font=('Microsoft Yahei', 12), command=self.reg_func)
        btn_reg.pack(side=LEFT, ipady=3)

        btn_login = Button(btn_frame, text="Login", bg="lightblue", fg="black", width=15,
                                font=('Microsoft Yahei', 12), command=self.login_func)
        btn_login.pack(side=RIGHT, ipady=3)
        btn_frame.pack(fill=X, padx=20, pady=20)

    def show(self):
        """
        调用实例方法给登录界面做整体布局
        """
        self.set_panel_position()
        self.config_for_reg_panel()
        self.set_title()
        self.set_form()
        self.set_btn()
        self.login_frame.mainloop()

    def close(self):
        """
        实现对界面的关闭
        """
        # 先判断是否有界面
        if self.login_frame == None:
            print("未显示界面")
        else:
            self.login_frame.destroy()

    def get_input(self):
        """
        获取用户输入的用户名和密码
        :return: 返回获得的用户名和密码
        """
        return self.username.get(), self.password.get()

    def login_func(self):
        """
        封装到登陆界面中的登录按钮的功能。
        """
        username, password = self.get_input()
        client = Client()
        check_result = client.send_login_info(username, password)
        if check_result == "登录成功！":
            messagebox.showinfo(title="Success", message="登陆成功！")
            self.close()
            main_panel = MainPanel(username, client)
            Thread(target=main_panel.handle_msg).start()
            # print("线程创建成功...")
            main_panel.show()
        elif check_result == "密码输入有误，请重新输入！":
            messagebox.showerror(title="Error", message="密码输入有误，请重新输入！")
        elif check_result == "不存在该用户，请先注册！":
            messagebox.showerror(title="Error", message="不存在该用户，请先注册！")

    def reg_func(self):
        """
        封装到登录界面的注册按钮中，实现从登录界面跳转到注册界面
        """
        self.close()
        reg_panel = RegPanel()
        reg_panel.show()


class RegPanel:
    """注册界面模板类，只需另外传入其他对象的方法"""
    def __init__(self):
        self.reg_frame = Tk()
        self.username = None
        self.password = None
        self.confirm = None

    def set_panel_position(self):
        """设置注册界面在屏幕中的位置和大小"""
        screen_width = self.reg_frame.winfo_screenwidth()
        screen_height = self.reg_frame.winfo_screenheight()
        width = 400
        height = 360
        gm_str = "%dx%d+%d+%d" % (width, height, (screen_width - width) / 2, (screen_height - 1.2 * height) / 2)
        self.reg_frame.geometry(gm_str)

    def config_for_reg_panel(self):
        """给注册界面设置其他配置"""
        self.reg_frame.configure(background="lightblue")

        # 设置窗口关闭按钮时，调用方法，用于退出时关闭socket连接
        self.reg_frame.protocol("WM_DELETE_WINDOW", self.close_callback)

        # 界面可调整大小
        self.reg_frame.resizable(width=False, height=False)
        self.reg_frame.title("Register")

    def set_title(self):
        """放置界面标题"""
        title_lable = Label(self.reg_frame, text="MyChat - Register", font=("Microsoft Yahei", 16), fg="black", bg="lightblue")
        title_lable.pack(ipady=10, fill=X)

    def set_form(self):
        """放置注册表单"""
        form_frame = Frame(self.reg_frame, bg="lightblue")
        form_frame.pack(fill=X, padx=20, pady=10)

        # 设置用户名、密码标签
        Label(form_frame, text="username：", font=("Microsoft Yahei", 12), bg="lightblue", fg="black").grid(row=0, column=1, pady=20)
        Label(form_frame, text="password：", font=("Microsoft Yahei", 12), bg="lightblue", fg="black").grid(row=1, column=1, pady=20)
        Label(form_frame, text=" confirm：", font=("Microsoft", 12), bg="lightblue", fg="black").grid(row=2, column=1, pady=20)

        # 设置变量，存储用户名和密码
        self.username = StringVar()
        self.password = StringVar()
        self.confirm = StringVar()

        # 设置输入框
        Entry(form_frame, textvariable=self.username, bg="#e3e3e3", width=30).grid(row=0, column=2, ipady=1)
        Entry(form_frame, textvariable=self.password, show="*", bg="#e3e3e3", width=30) \
            .grid(row=1, column=2, ipady=1)
        Entry(form_frame, textvariable=self.confirm, show="*", bg="#e3e3e3", width=30) \
            .grid(row=2, column=2, ipady=1)

    def set_btn(self):
        """放置取消和注册按钮"""
        btn_frame = Frame(self.reg_frame, bg="lightblue")
        btn_quit = Button(btn_frame, text="Cancel", bg="lightblue", fg="black", width=15,
                          font=('Microsoft Yahei', 12), command=self.quit_func)
        btn_quit.pack(side=LEFT, ipady=3)

        btn_reg = Button(btn_frame, text="Register", bg="lightblue", fg="black", width=15,
                         font=('Microsoft Yahei', 12), command=self.reg_func)
        btn_reg.pack(side=RIGHT, ipady=3)
        btn_frame.pack(fill=X, padx=20, pady=20)

    def show(self):
        """注册界面布局"""
        self.set_panel_position()
        self.config_for_reg_panel()
        self.set_title()
        self.set_form()
        self.set_btn()

        # 启动注册界面，让其显示
        self.reg_frame.mainloop()

    def close(self):
        if self.reg_frame == None:
            print("未显示界面")
        else:
            self.reg_frame.destroy()

    def get_input(self):
        """
        获取输入的用户名、密码、确认密码
        :return: 获取得到的用户名、密码和确认密码
        """
        return self.username.get(), self.password.get(), self.confirm.get()

    def quit_func(self):
        """
        封装到注册界面中的取消按钮中，实现从注册界面跳转到登陆界面
        """
        self.close()
        login_panel = LoginPanel()
        login_panel.show()

    def reg_func(self):
        """
        封装到注册界面的注册按钮中
        """
        username, password, confirm = self.get_input()
        client = Client()
        ret = client.send_register_info(username, password, confirm)
        print(ret)
        if ret == "密码不一致，请重新输入！":
            messagebox.showerror(title="Error", message="密码不一致，请重新输入！")
        else:
            if ret == "抱歉，用户名已存在！":
                messagebox.showerror(title="Error", message="抱歉，用户名已存在！")
            elif ret == "注册成功！":
                # 注册成功后提示，然后跳回登录界面
                messagebox.showinfo(title="Success", message="注册成功！")
                self.close()
                login_panel = LoginPanel()
                login_panel.show()
            else:
                messagebox.showerror(title="Error", message="发生未知错误！")

    def close_callback(self):
        self.close()
        login_panel = LoginPanel()
        login_panel.show()


class MainPanel:
    """主界面模板类，只需另外传入其他对象的方法"""
    def __init__(self, username, client:Client):
        """初始化实例属性，用户名、在线列表、消息框、消息输入框等"""
        print("初始化主界面")
        self.main_frame = Tk()
        self.client = client
        self.username = username
        self.online_list_box = None
        self.file_list_box = None
        self.msg_box = None
        self.input_box = None
        self.progress_label = None

        self.is_uploading= False
        self.is_downloading = False

    def set_panel_position(self):
        """
        设置聊天主界面在屏幕的位置和大小
        """
        width = 1000
        height = 500
        screen_width = self.main_frame.winfo_screenwidth()
        screen_height = self.main_frame.winfo_screenheight()
        gm_str = "%dx%d+%d+%d" % (width, height, (screen_width - width) / 2,
                                  (screen_height - 1.2 * height) / 2)
        self.main_frame.geometry(gm_str)
        self.main_frame.minsize(width, height)  # 设置最小尺寸

    def config_for_mian_panel(self):
        """
        给主界面设置其他配置
        """
        self.main_frame.title("MyChat")
        self.main_frame.configure(background="lightblue")

        # 设置窗口关闭按钮时，调用方法，用于退出时关闭socket连接
        self.main_frame.protocol("WM_DELETE_WINDOW", self.close_callback)
        self.main_frame.rowconfigure(1, weight=1)
        self.main_frame.columnconfigure(0, weight=1)
        self.main_frame.columnconfigure(1, weight=2)
        self.main_frame.columnconfigure(2, weight=1)

    def set_online_list(self):
        """
        设置在线用户列表
        """
        online_list_var = StringVar()  # 设置变量，储存在线列表中的值
        self.online_list_box = Listbox(self.main_frame, selectmode=NO, listvariable=online_list_var, bg="lightblue", fg="black", font=("Microsoft Yahei", 14), highlightcolor="white")
        self.online_list_box.grid(row=1, column=0, rowspan=3, sticky=N + S, padx=10, pady=(0, 5))

        # 给在线列表设置滚动栏
        list_sr_bar = Scrollbar(self.main_frame)
        list_sr_bar.grid(row=1, column=0, sticky=N + S + E, rowspan=3, pady=(0, 5))

        # 设置滚动效果命令，即下拉滚动条和鼠标滚动
        list_sr_bar['command'] = self.online_list_box.yview
        self.online_list_box['yscrollcommand'] = list_sr_bar.set

    def set_file_list(self):
        """
        设置服务器文件列表
        """
        self.file_list_var = Variable(value=[])  # 设置变量，存储文件列表中的值
        self.file_list_box = Listbox(self.main_frame, selectmode=SINGLE, listvariable=self.file_list_var, bg="lightblue", fg="black", font=("Microsoft Yahei", 12), highlightcolor="white")
        self.file_list_box.grid(row=1, column=2, rowspan=2, sticky=N + S + E + W, padx=(5, 10), pady=(0, 5))

        # 给文件列表设置滚动栏
        file_sr_bar = Scrollbar(self.main_frame)
        file_sr_bar.grid(row=1, column=2, sticky=N + S + E, rowspan=2, pady=(0, 5))

        # 设置滚动效果命令
        file_sr_bar['command'] = self.file_list_box.yview
        self.file_list_box['yscrollcommand'] = file_sr_bar.set

        self.file_list_box.bind("<<ListboxSelect>>", self.handle_download_file_func)

        # 添加进度标签
        self.download_progress = StringVar(value="Download: 0%")
        self.progress_label = Label(self.main_frame, textvariable=self.download_progress, font=("Microsoft Yahei", 10), bg="lightblue", fg="black")
        self.progress_label.grid(row=3, column=2, sticky=W, padx=(5, 10), pady=(5, 0))

        self.client.send_filelists_request()

    def handle_download_file_func(self, event):
        filename_idxs = self.file_list_box.curselection()
        if filename_idxs:
            if self.is_downloading:
                messagebox.showinfo(title="Failure", message=f"You can't download 2 files at same time.")
                return
            filename = str(self.file_list_box.get(filename_idxs[0]))
            home_dir = Path.home()
            download_dir = os.path.join(home_dir, "Downloads")
            self.is_downloading=True
            Thread(target=self.wrapper_for_download_request, args=(filename, download_dir)).start()
            
    def wrapper_for_download_request(self, filename, download_dir):
        try:
            self.client.send_download_request(filename, download_dir, self.update_download_progress)
            messagebox.showinfo(title="Success", message=f"下载成功！路径为{download_dir}")
        finally:
            self.is_downloading=False
    def update_download_progress(self, progress):
        """更新进度标签显示"""
        if self.progress_label:
            self.download_progress.set(f"Download: {progress}%")

    def update_upload_progress(self, progress):
        """更新进度标签显示"""
        if self.progress_label:
            self.upload_progress.set(f"Upload: {progress}%")

    def set_msg_box(self):
        """
        设置聊天消息显示框
        """
        # 设置消息滚动栏
        msg_sr_bar = Scrollbar(self.main_frame)
        msg_sr_bar.grid(row=1, column=1, sticky=E + N + S, padx=(0, 10))

        # 创建消息框
        self.msg_box = Text(self.main_frame, bg="lightblue", height=1, highlightcolor="white", highlightthickness=1)

        # 显示消息的文本框不可编辑，当需要修改内容时再修改版为可以编辑模式 NORMAL
        # 消息框的其他设置，以及位置摆放
        self.msg_box.config(state=DISABLED)
        self.msg_box.tag_configure('greencolor', foreground='green')
        self.msg_box.tag_configure('bluecolor', foreground='blue')
        self.msg_box.grid(row=1, column=1, sticky=W + E + N + S, padx=(10, 30))

        msg_sr_bar["command"] = self.msg_box.yview
        self.msg_box["yscrollcommand"] = msg_sr_bar.set

    def set_input_box(self):
        """
        设置聊天输入窗口
        """
        # 设置聊天输入窗口滚动栏
        send_sr_bar = Scrollbar(self.main_frame)
        send_sr_bar.grid(row=2, column=1, sticky=E + N + S, padx=(0, 10), pady=10)

        # 设置聊天输入窗口
        self.input_box = Text(self.main_frame, bg="lightblue", height=11, highlightcolor="white", highlightbackground="#444444", highlightthickness=3)
        self.input_box.see(END)
        self.input_box.grid(row=2, column=1, sticky=W + E + N + S, padx=(10, 30), pady=10)

        send_sr_bar["command"] = self.input_box.yview
        self.input_box["yscrollcommand"] = send_sr_bar.set

    def set_btn(self):
        """
        设置发送和清空按钮
        """
        Button(self.main_frame, text="Send", bg="lightblue", font=("Microsoft Yahei", 14), fg="black", command=self.send_func).grid(row=3, column=1, pady=5, padx=10, sticky=W, ipady=3, ipadx=10)
        Button(self.main_frame, text="Clear", bg="lightblue", font=("Microsoft Yahei", 14), fg="black", command=self.clear_input_box).grid(row=3, column=1, pady=5, sticky=W, padx=(110, 0), ipady=3, ipadx=10)
        # 在第三行第一列右侧添加上传进度标签
        self.upload_progress = StringVar(value="Upload: 0%")
        self.upload_progress_label = Label(self.main_frame, textvariable=self.upload_progress, font=("Microsoft Yahei", 10), bg="lightblue", fg="black")
        self.upload_progress_label.grid(row=3, column=1, pady=5, sticky=E, padx=(0, 10))
        
        # Upload按钮放在进度标签的左边
        self.upload_button = Button(self.main_frame, text="Upload File", bg="lightblue", font=("Microsoft Yahei", 14), fg="black", command=self.upload_file_func)
        self.upload_button.grid(row=3, column=1, pady=5, sticky=E, padx=(0, 180), ipady=3, ipadx=10)

    def show(self):
        """主界面布局"""
        self.set_panel_position()
        self.config_for_mian_panel()

        # 设置标题
        Label(self.main_frame, text="MyChat：" + self.username, font=("Microsoft Yahei", 13), bg="lightblue", fg="black").grid(row=0, column=0, ipady=10, padx=10, columnspan=2, sticky=W)
        self.set_online_list()
        self.set_msg_box()
        self.set_input_box()
        self.set_btn()
        self.set_file_list()

        # 启动
        self.main_frame.mainloop()

    def handle_msg(self):
        """
        处理关于在线用户列表和消息框中内容的信息
        """
        time.sleep(2)  # 暂停一下，等待主界面渲染完毕
        while True:
            try:
                # 获取数据类型：在线用户列表、消息内容
                recv_data = self.client.recv_data()
                if recv_data:
                    print(recv_data)
                    ret = re.match(r"(#![\w]+#!)([\s\S]+)", recv_data)
                    option = ret.group(1)
                    print("recieved type: " + option)
                    if option == "#!onlines#!":
                        print("获取在线用户列表数据")
                        # 将一次性获取得到的用户名以 “#!”为标记分隔成一个列表
                        online_usernames = ret.group(2).split("#!")
                        online_usernames.remove("")  # 去除列表中的空字符串
                        print(online_usernames)
                        self.update_online_list(online_usernames)
                        print(online_usernames)
                    elif option == "#!message#!":  # 正则区分用户名和消息内容
                        print("获取新消息")
                        username_content = ret.group(2)
                        ret = re.match(r"(.*)#!([\s\S]*)", username_content)
                        username = ret.group(1)
                        content = ret.group(2)
                        self.set_msg_show_format(username, content)
                    elif option == "#!notices#!":
                        print("获取用户上下线通知")
                        notice = ret.group(2)  # 将通知提取出来
                        self.show_notice(notice)
                    elif option == "#!fileupload#!":
                        print("获取文件上传通知")
                        upload_msg = ret.group(2)  # 将文件上传通知提取出来
                        self.show_upload_notice(upload_msg)
                    elif option == "#!filelist#!":
                        file_names = ret.group(2).split("#!")
                        print(file_names)
                        self.file_list_var.set(file_names)

            except Exception as ret:
                print("接受服务器消息出错，消息接受子线程结束。" + str(ret))
                break

    def update_online_list(self, online_usernames):
        """刷新在线列表 -- 一遍又一遍地清空，再回填到列表中"""
        print("正在更新列表...")
        self.online_list_box.delete(0, END)  # 全部清空
        print("**********")
        for username in online_usernames:
            self.online_list_box.insert(0, username)

    def show_notice(self, notice):
        """
        在消息文本框中显示用户的上下线通知
        :param notice: 待显示的通知
        """
        self.msg_box.config(state=NORMAL)  # 文本框设置为可改变，实现文本插入
        self.msg_box.insert(END, notice, "red")
        self.msg_box.insert(END, "\n", "red")
        self.msg_box.config(state=DISABLED)  # 文本框设置为不可改变
        self.msg_box.see(END)  # 滚动到文本框的最底部

    def show_upload_notice(self, upload_msg):
        """
        在消息文本框中显示文件上传通知
        :param upload_msg: 待显示的文件上传通知
        """
        self.msg_box.config(state=NORMAL)  # 文本框设置为可改变，实现文本插入
        self.msg_box.insert(END, upload_msg + "\n", "greencolor")
        self.msg_box.config(state=DISABLED)  # 文本框设置为不可改变
        self.msg_box.see(END)  # 滚动到文本框的最底部
        self.client.send_filelists_request()

    def set_msg_show_format(self, username, content):
        """
        将接受到的消息显示在消息文本框中，自己的消息用蓝色的，别人的消息用黑色
        :param username: 发送消息的用户的用户名
        :param content: 待显示的消息内容
        """
        self.msg_box.config(state=NORMAL)
        title = username + " " + time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()) + "\n"
        if username == self.username:
            self.msg_box.insert(END, title, "blue")
        else:
            self.msg_box.insert(END, title, "black")
        self.msg_box.insert(END, content + "\n")
        self.msg_box.config(state=DISABLED)
        self.msg_box.see(END)

    def clear_input_box(self):
        """清空消息输入框"""
        self.input_box.delete('0.0', END)

    def get_input_box_content(self):
        return self.input_box.get('0.0', END)

    def send_func(self):
        """
        封装到主界面中的发送消息按钮中
        """
        content = self.get_input_box_content()
        self.client.send_msg(content)
        self.clear_input_box()

    def close(self):
        if self.main_frame == None:
            print("未显示界面")
        else:
            self.main_frame.destroy()

    def close_callback(self):
        self.client.close()
        self.close()

    def upload_file_func(self):
        """Upload file button handler"""
        if self.is_uploading:
            upload_msg = f"[File Upload] You can't upload 2 files at the same time."
            self.show_upload_status(upload_msg)
            return
        file_path = filedialog.askopenfilename()
        if file_path:
            self.is_uploading=True
            Thread(target=self.upload_file, args=(file_path,)).start()
        else:
            upload_msg = f"[File Upload] file path is empty"
            self.show_upload_status(upload_msg)
        
    def upload_file(self, file_path):
        """Handle file upload"""
        try:
            upload_msg = f"[File Upload] {os.path.basename(file_path)} - uploading..."
            self.show_upload_status(upload_msg)
            result = self.client.send_file(file_path, self.username, self.update_upload_progress)
            if result:
                status_msg = f"[File Upload] {os.path.basename(file_path)} - upload completed successfully!"
                self.show_upload_status(status_msg)
            else:
                status_msg = f"[File Upload] {os.path.basename(file_path)} - upload failed!"
                self.show_upload_status(status_msg)
        except Exception as e:
            status_msg = f"[File Upload] {os.path.basename(file_path)} - upload error: {str(e)}"
            self.show_upload_status(status_msg)
        finally:
            self.is_uploading=False
            
    def show_upload_status(self, message):
        """Show upload status in message box"""
        self.msg_box.config(state=NORMAL)
        self.msg_box.insert(END, message + "\n", "greencolor")
        self.msg_box.config(state=DISABLED)
        self.msg_box.see(END)

if __name__ == "__main__":
    login_panel = LoginPanel()
    login_panel.show()
