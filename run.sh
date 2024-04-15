# rm -rf build && mkdir build && cd build && cmake .. && make -j12 &&
cd build && cmake .. && make -j12 &&

./bin/bench_ecs_sm2
# ./bin/test_ecs_sm2
# ./bin/test_sm9_pairing
# ./bin/test_ecdsa_sign
# ./bin/test_sm2_sign
# ./bin/test_sm9_sign
# ./bin/test_wb_sm9_sign
# ./bin/test_wb_sm9_multiprocesses
# ./bin/test_wb_mask_ecdsa
# ./bin/test_wb_mask_ecdsa_multiprocesses