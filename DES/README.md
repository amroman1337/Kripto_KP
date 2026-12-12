```powershell
g++ -std=c++17 -O2 -pthread src/main.cpp -o DES_kp.exe
g++ -std=c++17 -O2 -pthread tests/tests.cpp -o DES_tests.exe
.\DES_tests.exe
.\DES_kp.exe demo
```