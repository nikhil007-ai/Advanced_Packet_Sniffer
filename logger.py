import datetime


def save_log(data):

    with open("captures/logs.txt", "a") as file:

        file.write(f"""
==============================
Time: {datetime.datetime.now()}
{data}
==============================
""")