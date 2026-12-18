## Сборка в VS Code

Требуется компилятор с C++17 и библиотека GMP (длинная арифметика). На Linux с установленными g++ и libgmp-dev:

```bash
sudo apt install build-essential libgmp-dev

g++ -std=c++17 -O2 -pthread src/*.cpp -lgmpxx -lgmp -o rsa_kp
g++ -std=c++17 -O2 -pthread tests/tests.cpp src/arithmetic.cpp src/primality.cpp src/rsa.cpp src/rsa_files.cpp src/wiener.cpp -lgmpxx -lgmp -o rsa_tests
./rsa_tests
```

## Демонстрация шифрования файлов и атаки Винера/ Демонстрация математических алгоритмов

```powershell
./rsa_kp demo-files
./rsa_kp demo
```

Первая команда генерирует обычную пару ключей, шифрует и восстанавливает все пять образцов, сравнивает содержимое побайтово. До двух файлов одновременно обрабатываются асинхронно. Внутри каждого файла независимые блоки разделяются между двумя вычислительными задачами. Затем проверяется атака Винера на обычном и специально слабом ключах.

Результаты создаются в `result/demo/`: зашифрованные файлы в `encrypted/`, восстановленные в `restored/`
