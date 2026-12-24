import win11toast
import time

print("Showing toast with launch parameter...")
win11toast.toast("Test Title", "Test Message", launch="https://google.com")
print("Check if clicking it opens Google.")
time.sleep(5)
