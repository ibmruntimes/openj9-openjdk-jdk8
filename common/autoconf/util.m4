#
# Copyright (c) 2011, 2024, Oracle and/or its affiliates. All rights reserved.
# DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
#
# This code is free software; you can redistribute it and/or modify it
# under the terms of the GNU General Public License version 2 only, as
# published by the Free Software Foundation.  Oracle designates this
# particular file as subject to the "Classpath" exception as provided
# by Oracle in the LICENSE file that accompanied this code.
#
# This code is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
# FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License
# version 2 for more details (a copy is included in the LICENSE file that
# accompanied this code).
#
# You should have received a copy of the GNU General Public License version
# 2 along with this work; if not, write to the Free Software Foundation,
# Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301 USA.
#
# Please contact Oracle, 500 Oracle Parkway, Redwood Shores, CA 94065 USA
# or visit www.oracle.com if you need additional information or have any
# questions.
#

# ===========================================================================
# (c) Copyright IBM Corp. 2026, 2026 All Rights Reserved
# ===========================================================================

###############################################################################
# Overwrite the existing version of AC_PROG_CC with our own custom variant.
# Unlike the regular AC_PROG_CC, the compiler list must always be passed.
# This avoids the C11 (-std=gnu11) probe added to the macro in autoconf 2.70
# and later. Backported from jdk11.
AC_DEFUN([AC_PROG_CC],
[
  AC_LANG_PUSH(C)
  AC_ARG_VAR([CC], [C compiler command])
  AC_ARG_VAR([CFLAGS], [C compiler flags])

  _AC_ARG_VAR_LDFLAGS()
  _AC_ARG_VAR_LIBS()
  _AC_ARG_VAR_CPPFLAGS()

  AC_CHECK_TOOLS(CC, [$1])

  test -z "$CC" && AC_MSG_FAILURE([no acceptable C compiler found in \$PATH])

  # Provide some information about the compiler.
  _AS_ECHO_LOG([checking for _AC_LANG compiler version])
  set X $ac_compile
  ac_compiler=$[2]
  for ac_option in --version -v -V -qversion -version; do
    _AC_DO_LIMIT([$ac_compiler $ac_option >&AS_MESSAGE_LOG_FD])
  done

  m4_expand_once([_AC_COMPILER_EXEEXT])
  m4_expand_once([_AC_COMPILER_OBJEXT])

  _AC_PROG_CC_G

  AC_LANG_POP(C)
])

###############################################################################
# Overwrite the existing version of AC_PROG_CXX with our own custom variant.
# Unlike the regular AC_PROG_CXX, the compiler list must always be passed.
AC_DEFUN([AC_PROG_CXX],
[
  AC_LANG_PUSH(C++)
  AC_ARG_VAR([CXX], [C++ compiler command])
  AC_ARG_VAR([CXXFLAGS], [C++ compiler flags])

  _AC_ARG_VAR_LDFLAGS()
  _AC_ARG_VAR_LIBS()
  _AC_ARG_VAR_CPPFLAGS()

  AC_CHECK_TOOLS(CXX, [$1])

  # Provide some information about the compiler.
  _AS_ECHO_LOG([checking for _AC_LANG compiler version])
  set X $ac_compile
  ac_compiler=$[2]
  for ac_option in --version -v -V -qversion; do
    _AC_DO_LIMIT([$ac_compiler $ac_option >&AS_MESSAGE_LOG_FD])
  done

  m4_expand_once([_AC_COMPILER_EXEEXT])
  m4_expand_once([_AC_COMPILER_OBJEXT])

  _AC_PROG_CXX_G

  AC_LANG_POP(C++)
])
