# docker pull aflplusplus/aflplusplus
# docker run -ti -v /home/acaccel/cns/hw3/fuzzing:/AFLplusplus/work -w /AFLplusplus/work aflplusplus/aflplusplus

afl-gcc-fast -O3 app.c -o app
afl-fuzz -i seed -o out -- ./app
cp out/default/crashes/* ./crash/
rm crash/README.txt

afl-gcc-fast -fsanitize=address -O3 app.c -o app_asan
for file in crash/*; do
    echo -e "\n"
    ./app_asan < $file
done

# rm -rf ./out/default && rm -rf ./crash/* && rm app && rm app_asan