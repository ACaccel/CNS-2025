========== Environment ==============
# problem 1
sudo apt-get install expect

# problem 3
docker pull aflplusplus/aflplusplus

========== Execution ==============
# problem 1
1. python3 code1.py
2. go to ./src/code1_asset, and then execute ./connect.sh

# problem 3
docker run -ti -v ./src/code3_asset/fuzzing:/AFLplusplus/work -w /AFLplusplus/work aflplusplus/aflplusplus
# in the container, execute:
./afl_asan.sh