; Replacing register loop plus direct complex handlers and careful boundaries.
; Pure cold validation/device helpers have one shared implementation.
%include "src/v2/cold_links.inc"
%ifdef V2_SPLIT_CORE
V2_BIND_COLD
%define .text .cold
%endif
%define V2_CHECKED_COPY 1
%define V2_CAREFUL_FETCH 1
%include "src/v2/checked_names.inc"
%include "src/v2/core.inc"
%define V2_REMOVE_CHECKED_NAMES 1
%include "src/v2/checked_names.inc"
%undef V2_REMOVE_CHECKED_NAMES
%undef V2_CHECKED_COPY
%undef V2_CAREFUL_FETCH
%ifdef V2_SPLIT_CORE
%undef .text
V2_BIND_MAIN
section .text
%endif
%define V2_COMPLEX_COPY 1
%include "src/v2/complex_names.inc"
%include "src/v2/core.inc"
%define V2_REMOVE_COMPLEX_NAMES 1
%include "src/v2/complex_names.inc"
%undef V2_REMOVE_COMPLEX_NAMES
%undef V2_COMPLEX_COPY
%include "src/v2/checked_exports.inc"
%include "src/v2/scalar.inc"
%include "src/v2/tight.inc"
%ifdef V2_SPLIT_CORE
%define V2_COLD_LINK_BODIES 1
%include "src/v2/cold_links.inc"
%undef V2_COLD_LINK_BODIES
%endif
