rm -rf build && mkdir build && cd build && cmake .. && make -j12 &&
# cd build && cmake .. && make -j12 &&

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
# ./bin/bench_sm9
# ./bin/bench_sm9_ver
# ./bin/bench_sm9_enc
# ./bin/bench_sm9_dec
# ./bin/bench_co_sm9_gkey_s
# ./bin/bench_co_sm9_gkey_e
# ./bin/bench_co_sm9_dec
# ./bin/bench_co_sm9


# test正确性测试
# ./bin/test_ecs_sm2
# ./bin/test_sm9_pairing
# ./bin/test_ecdsa_sign
# ./bin/test_sm2_sign
# ./bin/test_sm9_sign
# ./bin/test_wb_sm9_sign
# ./bin/test_wb_sm9_multiprocesses
# ./bin/test_wb_mask_ecdsa
# ./bin/test_wb_mask_ecdsa_multiprocesses

# demo运行示例
# ./bin/demo_ecdsa
# ./bin/demo_sm3
# ./bin/demo_sm2
# ./bin/demo_co_sm2
# ./bin/demo_sm9
# ./bin/demo_test
# ./bin/demo_masking_sm9
# ./bin/demo_double_masking_sm9
# ./bin/demo_co_sm9
# ./bin/demo_masking_ecdsa
./bin/demo_ecs_sm2