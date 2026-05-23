#!/usr/bin/env python3

import sys
import frida
import threading
import os
import shutil
import argparse
import tempfile
import subprocess
import re
import paramiko
from scp import SCPClient
from tqdm import tqdm
import traceback

DUMP_JS = os.path.join(os.path.dirname(os.path.realpath(__file__)), 'dump.js')

User = 'root'
Password = 'alpine'
Host = 'localhost'
Port = 2222
KeyFileName = None

TEMP_DIR = tempfile.gettempdir()
PAYLOAD_DIR = 'Payload'
PAYLOAD_PATH = os.path.join(TEMP_DIR, PAYLOAD_DIR)
file_dict = {}

finished = threading.Event()


def get_usb_iphone():
    device_manager = frida.get_device_manager()
    changed = threading.Event()

    def on_changed():
        changed.set()

    device_manager.on('changed', on_changed)

    device = None
    while device is None:
        devices = [dev for dev in device_manager.enumerate_devices() if dev.type == 'usb']
        if not devices:
            print('Waiting for USB device...')
            changed.wait()
        else:
            device = devices[0]

    device_manager.off('changed', on_changed)
    return device


def generate_ipa(path, display_name):
    ipa_filename = display_name + '.ipa'
    print('Generating "{}"'.format(ipa_filename))
    try:
        app_name = file_dict['app']
        for key, value in file_dict.items():
            if key != 'app':
                shutil.move(os.path.join(path, key), os.path.join(path, app_name, value))
        zip_args = ('zip', '-qr', os.path.join(os.getcwd(), ipa_filename), './' + PAYLOAD_DIR)
        subprocess.check_call(zip_args, cwd=TEMP_DIR)
        shutil.rmtree(PAYLOAD_PATH)
    except Exception as e:
        print(e)
        finished.set()


def on_message(message, data):
    t = tqdm(unit='B', unit_scale=True, unit_divisor=1024, miniters=1)
    last_sent = [0]

    def progress(filename, size, sent):
        name = filename if isinstance(filename, str) else filename.decode('utf-8')
        t.desc = os.path.basename(name)
        t.total = size
        t.update(sent - last_sent[0])
        last_sent[0] = 0 if size == sent else sent

    if message.get('type') == 'error':
        print('\n[JS Error] {}'.format(message.get('description', '')))
        print(message.get('stack', ''))
        finished.set()
    elif message.get('type') == 'send':
        payload = message.get('payload', {})

        if 'dump' in payload:
            dump_path = payload['dump']
            origin_path = payload['path']

            if dump_path is None:
                t.close()
                return

            try:
                with SCPClient(ssh.get_transport(), progress=progress, socket_timeout=60) as scp:
                    scp.get(dump_path, PAYLOAD_PATH + '/')
            except Exception as e:
                print('\n[SCP Error] {}: {}'.format(dump_path, e))
                t.close()
                return

            try:
                subprocess.check_call(('chmod', '655', os.path.join(PAYLOAD_PATH, os.path.basename(dump_path))))
            except subprocess.CalledProcessError:
                pass

            index = origin_path.find('.app/')
            file_dict[os.path.basename(dump_path)] = origin_path[index + 5:]

        if 'app' in payload:
            app_path = payload['app']
            try:
                with SCPClient(ssh.get_transport(), progress=progress, socket_timeout=60) as scp:
                    scp.get(app_path, PAYLOAD_PATH + '/', recursive=True)
            except Exception as e:
                print('\n[SCP Error] {}: {}'.format(app_path, e))
                t.close()
                return

            try:
                subprocess.check_call(('chmod', '755', os.path.join(PAYLOAD_PATH, os.path.basename(app_path))))
            except subprocess.CalledProcessError:
                pass

            file_dict['app'] = os.path.basename(app_path)

        if 'done' in payload:
            finished.set()

    t.close()


def compare_applications(a, b):
    a_running = a.pid != 0
    b_running = b.pid != 0
    if a_running == b_running:
        return (a.name > b.name) - (a.name < b.name)
    return -1 if a_running else 1


def cmp_to_key(mycmp):
    class K:
        def __init__(self, obj): self.obj = obj
        def __lt__(self, other): return mycmp(self.obj, other.obj) < 0
        def __gt__(self, other): return mycmp(self.obj, other.obj) > 0
        def __eq__(self, other): return mycmp(self.obj, other.obj) == 0
        def __le__(self, other): return mycmp(self.obj, other.obj) <= 0
        def __ge__(self, other): return mycmp(self.obj, other.obj) >= 0
        def __ne__(self, other): return mycmp(self.obj, other.obj) != 0
    return K


def get_applications(device):
    try:
        return device.enumerate_applications()
    except Exception as e:
        sys.exit('Failed to enumerate applications: %s' % e)


def list_applications(device):
    applications = get_applications(device)

    if applications:
        pid_w  = max(len(str(app.pid))        for app in applications)
        name_w = max(len(app.name)             for app in applications)
        id_w   = max(len(app.identifier)       for app in applications)
    else:
        pid_w = name_w = id_w = 0

    row = '{:>{}}  {:<{}}  {:<{}}'.format
    print(row('PID', pid_w, 'Name', name_w, 'Identifier', id_w))
    print('{}  {}  {}'.format('-' * pid_w, '-' * name_w, '-' * id_w))
    for app in sorted(applications, key=cmp_to_key(compare_applications)):
        pid_str = '-' if app.pid == 0 else str(app.pid)
        print(row(pid_str, pid_w, app.name, name_w, app.identifier, id_w))


def load_js_file(session, filename):
    with open(filename, 'r', encoding='utf-8') as f:
        source = f.read()
    script = session.create_script(source)
    script.on('message', on_message)
    script.load()
    return script


def create_dir(path):
    path = path.strip().rstrip('\\')
    if os.path.exists(path):
        shutil.rmtree(path)
    os.makedirs(path, exist_ok=True)


def open_target_app(device, name_or_bundleid):
    print('Opening {}'.format(name_or_bundleid))

    pid = 0
    session = None
    display_name = ''
    bundle_identifier = ''

    for app in get_applications(device):
        if name_or_bundleid in (app.identifier, app.name):
            pid = app.pid
            display_name = app.name
            bundle_identifier = app.identifier
            break

    try:
        if not pid:
            pid = device.spawn([bundle_identifier])
            session = device.attach(pid)
            device.resume(pid)
        else:
            session = device.attach(pid)
    except Exception as e:
        print('Failed to attach: {}'.format(e))

    return session, display_name, bundle_identifier


def start_dump(session, ipa_name):
    print('Dumping {} to {}'.format(display_name, TEMP_DIR))

    script = load_js_file(session, DUMP_JS)
    script.post('dump')
    finished.wait()

    generate_ipa(PAYLOAD_PATH, ipa_name)

    if session:
        session.detach()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='frida-ios-dump — decrypt and extract IPAs from jailbroken iOS devices')
    parser.add_argument('-l', '--list',     dest='list_applications', action='store_true', help='List installed apps')
    parser.add_argument('-o', '--output',   dest='output_ipa',        help='Output IPA filename')
    parser.add_argument('-H', '--host',     dest='ssh_host',          help='SSH hostname (default: localhost)')
    parser.add_argument('-p', '--port',     dest='ssh_port',          help='SSH port (default: 2222)')
    parser.add_argument('-u', '--user',     dest='ssh_user',          help='SSH username (default: root)')
    parser.add_argument('-P', '--password', dest='ssh_password',      help='SSH password (default: alpine)')
    parser.add_argument('-K', '--key',      dest='ssh_key_filename',  help='SSH private key path')
    parser.add_argument('target', nargs='?', help='Bundle identifier or display name of the target app')

    args = parser.parse_args()

    if not sys.argv[1:]:
        parser.print_help()
        sys.exit(0)

    device = get_usb_iphone()

    if args.list_applications:
        list_applications(device)
        sys.exit(0)

    if args.ssh_host:        Host        = args.ssh_host
    if args.ssh_port:        Port        = int(args.ssh_port)
    if args.ssh_user:        User        = args.ssh_user
    if args.ssh_password:    Password    = args.ssh_password
    if args.ssh_key_filename: KeyFileName = args.ssh_key_filename

    exit_code = 0
    ssh = None

    try:
        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        ssh.connect(Host, port=Port, username=User, password=Password, key_filename=KeyFileName)

        create_dir(PAYLOAD_PATH)
        session, display_name, bundle_identifier = open_target_app(device, args.target)
        output_ipa = re.sub(r'\.ipa$', '', args.output_ipa or display_name)
        if session:
            start_dump(session, output_ipa)
    except paramiko.ssh_exception.NoValidConnectionsError as e:
        print(e)
        print('Check -H/--host and -p/--port')
        exit_code = 1
    except paramiko.AuthenticationException as e:
        print(e)
        print('Check -u/--user and -P/--password')
        exit_code = 1
    except Exception as e:
        print('Error: {} — {}'.format(type(e).__name__, e))
        traceback.print_exc()
        exit_code = 1
    finally:
        if ssh:
            ssh.close()
        if os.path.exists(PAYLOAD_PATH):
            shutil.rmtree(PAYLOAD_PATH)

    sys.exit(exit_code)
