cd ./test
rm -f test_final_fast_hex.c && cat equations_fast_hex.c list_overflows_fast.c wb_implicit_sm2.c > test_final_fast_hex.c

# 回到上一次目录
cd -
# rm -rf build && mkdir build && cd build
# cmake ..
cd build
make -j12 && ./bin/test_final_fast_hex