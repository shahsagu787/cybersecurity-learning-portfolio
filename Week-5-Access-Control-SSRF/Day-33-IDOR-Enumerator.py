import requests

url = "https://httpbin.org/get"

for user_id in range(1, 11):
    try:
        resp = requests.get(url, params={"id": user_id}, timeout=5)
        print(f"ID={user_id:2d} | Status={resp.status_code} | Length={len(resp.content)}")
    except requests.RequestException as err:
        print(f"ID={user_id:2d} | Error={err}")