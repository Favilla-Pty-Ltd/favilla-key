# Host test for src/seed_card_core.h (18 Dec 2026): renders filled-in seed cards
# as the KEY's camera would see them, then runs the KEY's own box finding,
# letter matching and word pick. Needs python3 with numpy, opencv and pillow.
#   make            4 cards
#   make many       16 cards and a total
#   make pass       40 passphrase cards (7 words) and a total
CXX ?= g++
.PHONY: all many pass clean
default: all
t_sc: test_seed_card.cpp ../../src/seed_card_core.h ../../src/seed_card_net.h wordlist_host.h
	$(CXX) -O2 -Wall -I../../src -o t_sc test_seed_card.cpp -lcrypto
	./t_sc --net net_vectors.bin
# The letter network: train_letters.py <EMNIST byclass dir> ../../src/seed_card_net.h
# (data: https://biometrics.nist.gov/cs_links/EMNIST/gzip.zip, not kept here)
libscnorm.so: norm_lib.cpp ../../src/seed_card_core.h
	$(CXX) -O2 -shared -fPIC -I../../src -o $@ norm_lib.cpp
wordlist_host.h: ../../src/bip39_wordlist.h
	python3 -c "import re;w=re.findall(r'\"([a-z]+)\"',open('$<').read());open('$@','w').write('static const char* const BIP39_WORDS[2048] = {'+','.join('\"%s\"'%x for x in w)+'};\n')"
all: t_sc
	@for s in 1 2 3 4; do python3 render.py out/$$s $$s >/dev/null && ./t_sc out/$$s | tail -1; done
many: t_sc
	@ok=0; for s in $$(seq 1 16); do python3 render.py out/$$s $$s >/dev/null; n=$$(./t_sc out/$$s | tail -1 | sed -E 's/.*: ([0-9]+) of 24.*/\1/'); ok=$$((ok+n)); done; echo "$$ok of 384 words right"
pass: t_sc
	@rm -rf out/pass_blank* out/p*; ok=0; for s in $$(seq 1 40); do python3 render_pass.py out/p$$s $$s; if ./t_sc --pass out/p$$s > out/p$$s/r; then ok=$$((ok+1)); else cat out/p$$s/r; fi; done; echo "$$ok of 40 passphrase cards right"; [ $$ok -eq 40 ]
clean:
	rm -rf out t_sc wordlist_host.h libscnorm.so
