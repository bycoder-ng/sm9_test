rm -rf build && mkdir build && cd build && cmake .. && make -j12 &&
# bench性能测试
# ./bin/bench_ecs_sm2
# ./bin/bench_sm2
# ./bin/bench_sm2_ver
# ./bin/bench_sm2_enc
# ./bin/bench_sm2_dec
# ./bin/bench_co_sm2
# ./bin/bench_co_sm2_dec
# ./bin/bench_co_sm2_gkey_s
# ./bin/bench_co_sm2_gkey_e

# ./bin/bench_co_sm2_sign_in_steps
# ./bin/bench_co_sm2_dec_in_steps
# ./bin/bench_co_sm2_gkey_s_in_steps
# ./bin/bench_co_sm2_gkey_e_in_steps
# ./bin/bench_sm9
# ./bin/bench_sm9_ver
# ./bin/bench_sm9_enc
# ./bin/bench_sm9_dec
./bin/bench_co_sm9
./bin/bench_co_sm9_dec
./bin/bench_co_sm9_gkey_s
./bin/bench_co_sm9_gkey_e

./bin/bench_co_sm9_sign_in_steps
./bin/bench_co_sm9_dec_in_steps
