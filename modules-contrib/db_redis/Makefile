# WARNING: do not run this directly, it should be run by the master Makefile

include ../../Makefile.defs

ifeq ($(shell pkg-config --exists hiredis && echo yes),)
# asked for by name (modules=... on the command line): fail, do not skip
ifneq ($(and $(filter command% environment%,$(origin modules)),$(filter %/db_redis,$(modules))),)
all modules install: ; @echo "ERROR: db_redis.so not built: compiling it needs the hiredis headers on this build host (libhiredis-dev or hiredis-devel; set PKG_CONFIG_PATH for a custom prefix)"; false
skip_targets=install_module_custom install_module_dbschema
else
$(info [skip] db_redis.so not built: compiling it needs the hiredis headers on this build host (libhiredis-dev or hiredis-devel; set PKG_CONFIG_PATH for a custom prefix))
skip_targets=all modules install install_module_custom install_module_dbschema
endif
.PHONY: all modules install $(skip_targets) clean proper realclean distclean maintainer-clean
$(skip_targets): ; @true
clean:
	-@rm -f *.o db_redis.so
proper realclean distclean maintainer-clean: clean
	-@rm -f *.d
else

auto_gen=
NAME=db_redis.so

DEFS+=$(shell pkg-config --cflags hiredis)
# <hiredis/hiredis.h>: older hiredis.pc files give only -I<prefix>/include/hiredis
hiredis_prefix=$(shell pkg-config --variable=prefix hiredis)
ifneq ($(hiredis_prefix),/usr)
DEFS+=$(addsuffix /include,$(addprefix -I,$(hiredis_prefix)))
endif
LIBS+=$(shell pkg-config --libs hiredis)

include ../../Makefile.modules

SCRIPTS_DIR?=../../scripts/

install_module_dbschema:
	mkdir -p $(data_prefix)/$(data_dir)/redis ; \
	for FILE in $(wildcard $(SCRIPTS_DIR)/redis/*) ; do \
		if [ -f $$FILE ] ; then \
		$(INSTALL_TOUCH) $$FILE \
			$(data_prefix)/$(data_dir)/redis/`basename "$$FILE"` ; \
		$(INSTALL_CFG) $$FILE \
			$(data_prefix)/$(data_dir)/redis/`basename "$$FILE"` ; \
		fi ;\
	done

endif
