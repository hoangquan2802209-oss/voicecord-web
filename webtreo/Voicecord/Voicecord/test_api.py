import requests
import time

# wait a moment for server to start
time.sleep(1)

base = 'http://127.0.0.1:8000'
admin_user = 'ciarawmin'
admin_pass = 'Hoangquan@2009'

print('Logging in as admin...')
login = requests.post(f'{base}/login', data={'username': admin_user, 'password': admin_pass})
print('login status:', login.status_code)
print('login body:', login.text)
if not login.ok:
    raise SystemExit('Login failed')

token = login.json().get('access_token')
headers = {'Authorization': f'Bearer {token}'}

print('\nGET /api/me')
r = requests.get(f'{base}/api/me', headers=headers)
print(r.status_code, r.text)

print('\nGET /api/tokens')
r = requests.get(f'{base}/api/tokens', headers=headers)
print(r.status_code)
print(r.text)

print('\nPOST /api/tokens/bulk/status')
r = requests.post(f'{base}/api/tokens/bulk/status', headers=headers, json={'status':'idle'})
print(r.status_code, r.text)
