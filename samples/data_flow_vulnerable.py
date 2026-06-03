import os


def run_backup():
    raw_name = input("backup name: ")
    command = "tar -czf " + raw_name + ".tgz data/"
    os.system(command)
