; ModuleID = 'D:\Encryp\ProjectEncryp\testdata\cfixtures\sm3.c'
source_filename = "D:\\Encryp\\ProjectEncryp\\testdata\\cfixtures\\sm3.c"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux5.10.0-gnu2.31.0"

; Function Attrs: nofree norecurse nosync nounwind memory(argmem: readwrite) uwtable
define void @compress(ptr noundef captures(none) %v, ptr noundef readonly captures(none) %block) local_unnamed_addr #0 !dbg !20 {
entry:
  %w = alloca [68 x i32], align 16, !DIAssignID !61
    #dbg_assign(i1 poison, !33, !DIExpression(), !61, ptr %w, !DIExpression(), !62)
    #dbg_value(ptr %v, !31, !DIExpression(), !62)
    #dbg_value(ptr %block, !32, !DIExpression(), !62)
  call void @llvm.lifetime.start.p0(ptr nonnull %w) #3, !dbg !63
    #dbg_value(i32 0, !37, !DIExpression(), !64)
  br label %for.body, !dbg !65

for.body:                                         ; preds = %entry, %for.body
  %indvars.iv = phi i64 [ 0, %entry ], [ %indvars.iv.next, %for.body ]
    #dbg_value(i64 %indvars.iv, !37, !DIExpression(), !64)
  %0 = shl nuw nsw i64 %indvars.iv, 2, !dbg !66
  %arrayidx = getelementptr inbounds nuw i8, ptr %block, i64 %0, !dbg !68
  %1 = load i8, ptr %arrayidx, align 1, !dbg !68, !tbaa !69
  %conv = zext i8 %1 to i32, !dbg !70
  %shl = shl nuw i32 %conv, 24, !dbg !71
  %arrayidx3 = getelementptr inbounds nuw i8, ptr %arrayidx, i64 1, !dbg !72
  %2 = load i8, ptr %arrayidx3, align 1, !dbg !72, !tbaa !69
  %conv4 = zext i8 %2 to i32, !dbg !73
  %shl5 = shl nuw nsw i32 %conv4, 16, !dbg !74
  %or = or disjoint i32 %shl5, %shl, !dbg !75
  %arrayidx9 = getelementptr inbounds nuw i8, ptr %arrayidx, i64 2, !dbg !76
  %3 = load i8, ptr %arrayidx9, align 1, !dbg !76, !tbaa !69
  %conv10 = zext i8 %3 to i32, !dbg !77
  %shl11 = shl nuw nsw i32 %conv10, 8, !dbg !78
  %or12 = or disjoint i32 %or, %shl11, !dbg !79
  %arrayidx16 = getelementptr inbounds nuw i8, ptr %arrayidx, i64 3, !dbg !80
  %4 = load i8, ptr %arrayidx16, align 1, !dbg !80, !tbaa !69
  %conv17 = zext i8 %4 to i32, !dbg !81
  %or18 = or disjoint i32 %or12, %conv17, !dbg !82
  %arrayidx20 = getelementptr inbounds nuw i32, ptr %w, i64 %indvars.iv, !dbg !83
  store i32 %or18, ptr %arrayidx20, align 4, !dbg !84, !tbaa !16
  %indvars.iv.next = add nuw nsw i64 %indvars.iv, 1, !dbg !85
    #dbg_value(i64 %indvars.iv.next, !37, !DIExpression(), !64)
  %exitcond.not = icmp eq i64 %indvars.iv.next, 16, !dbg !86
  br i1 %exitcond.not, label %for.body25, label %for.body, !dbg !87, !llvm.loop !88

for.cond.cleanup24:                               ; preds = %for.body25
  %5 = load i32, ptr %v, align 4, !dbg !92, !tbaa !16
    #dbg_value(i32 %5, !42, !DIExpression(), !62)
  %arrayidx60 = getelementptr inbounds nuw i8, ptr %v, i64 4, !dbg !93
  %6 = load i32, ptr %arrayidx60, align 4, !dbg !94, !tbaa !16
    #dbg_value(i32 %6, !43, !DIExpression(), !62)
  %arrayidx61 = getelementptr inbounds nuw i8, ptr %v, i64 8, !dbg !95
  %7 = load i32, ptr %arrayidx61, align 4, !dbg !96, !tbaa !16
    #dbg_value(i32 %7, !44, !DIExpression(), !62)
  %arrayidx62 = getelementptr inbounds nuw i8, ptr %v, i64 12, !dbg !97
  %8 = load i32, ptr %arrayidx62, align 4, !dbg !98, !tbaa !16
    #dbg_value(i32 %8, !45, !DIExpression(), !62)
  %arrayidx63 = getelementptr inbounds nuw i8, ptr %v, i64 16, !dbg !99
  %9 = load i32, ptr %arrayidx63, align 4, !dbg !100, !tbaa !16
    #dbg_value(i32 %9, !46, !DIExpression(), !62)
  %arrayidx64 = getelementptr inbounds nuw i8, ptr %v, i64 20, !dbg !101
  %10 = load i32, ptr %arrayidx64, align 4, !dbg !102, !tbaa !16
    #dbg_value(i32 %10, !47, !DIExpression(), !62)
  %arrayidx65 = getelementptr inbounds nuw i8, ptr %v, i64 24, !dbg !103
  %11 = load i32, ptr %arrayidx65, align 4, !dbg !104, !tbaa !16
    #dbg_value(i32 %11, !48, !DIExpression(), !62)
  %arrayidx66 = getelementptr inbounds nuw i8, ptr %v, i64 28, !dbg !105
  %12 = load i32, ptr %arrayidx66, align 4, !dbg !106, !tbaa !16
    #dbg_value(i32 %12, !49, !DIExpression(), !62)
    #dbg_value(i32 0, !50, !DIExpression(), !107)
    #dbg_value(i32 %5, !42, !DIExpression(), !62)
    #dbg_value(i32 %6, !43, !DIExpression(), !62)
    #dbg_value(i32 %11, !48, !DIExpression(), !62)
    #dbg_value(i32 %10, !47, !DIExpression(), !62)
    #dbg_value(i32 %9, !46, !DIExpression(), !62)
    #dbg_value(i32 %8, !45, !DIExpression(), !62)
    #dbg_value(i32 %7, !44, !DIExpression(), !62)
  br label %for.body72, !dbg !108

for.body25:                                       ; preds = %for.body, %for.body25
  %indvars.iv255 = phi i64 [ %indvars.iv.next256, %for.body25 ], [ 16, %for.body ]
    #dbg_value(i64 %indvars.iv255, !40, !DIExpression(), !109)
  %13 = getelementptr i32, ptr %w, i64 %indvars.iv255, !dbg !110
  %arrayidx27 = getelementptr i8, ptr %13, i64 -64, !dbg !110
  %14 = load i32, ptr %arrayidx27, align 4, !dbg !110, !tbaa !16
  %arrayidx30 = getelementptr i8, ptr %13, i64 -36, !dbg !112
  %15 = load i32, ptr %arrayidx30, align 4, !dbg !112, !tbaa !16
  %xor = xor i32 %15, %14, !dbg !113
  %arrayidx33 = getelementptr i8, ptr %13, i64 -12, !dbg !114
  %16 = load i32, ptr %arrayidx33, align 4, !dbg !114, !tbaa !16
  %or38 = tail call i32 @llvm.fshl.i32(i32 %16, i32 %16, i32 15), !dbg !115
  %xor39 = xor i32 %xor, %or38, !dbg !116
    #dbg_value(i32 %xor39, !117, !DIExpression(), !122)
  %or.i = tail call i32 @llvm.fshl.i32(i32 %xor39, i32 %xor39, i32 15), !dbg !124
  %or3.i = tail call i32 @llvm.fshl.i32(i32 %xor39, i32 %xor39, i32 23), !dbg !125
  %arrayidx42 = getelementptr i8, ptr %13, i64 -52, !dbg !126
  %17 = load i32, ptr %arrayidx42, align 4, !dbg !126, !tbaa !16
  %or48 = tail call i32 @llvm.fshl.i32(i32 %17, i32 %17, i32 7), !dbg !127
  %arrayidx52 = getelementptr i8, ptr %13, i64 -24, !dbg !128
  %18 = load i32, ptr %arrayidx52, align 4, !dbg !128, !tbaa !16
  %19 = xor i32 %18, %or48, !dbg !129
  %20 = xor i32 %19, %or.i, !dbg !130
  %21 = xor i32 %20, %or3.i, !dbg !130
  %xor53 = xor i32 %21, %xor39, !dbg !130
  store i32 %xor53, ptr %13, align 4, !dbg !131, !tbaa !16
  %indvars.iv.next256 = add nuw nsw i64 %indvars.iv255, 1, !dbg !132
    #dbg_value(i64 %indvars.iv.next256, !40, !DIExpression(), !109)
  %exitcond258.not = icmp eq i64 %indvars.iv.next256, 68, !dbg !133
  br i1 %exitcond258.not, label %for.cond.cleanup24, label %for.body25, !dbg !134, !llvm.loop !135

for.cond.cleanup71:                               ; preds = %if.end
  %xor143 = xor i32 %add126, %5, !dbg !138
  store i32 %xor143, ptr %v, align 4, !dbg !139, !tbaa !16
  %xor145 = xor i32 %a.0252, %6, !dbg !140
  store i32 %xor145, ptr %arrayidx60, align 4, !dbg !141, !tbaa !16
  %xor147 = xor i32 %or134, %7, !dbg !142
  store i32 %xor147, ptr %arrayidx61, align 4, !dbg !143, !tbaa !16
  %xor149 = xor i32 %c.0244, %8, !dbg !144
  store i32 %xor149, ptr %arrayidx62, align 4, !dbg !145, !tbaa !16
  %xor151 = xor i32 %xor4.i241, %9, !dbg !146
  store i32 %xor151, ptr %arrayidx63, align 4, !dbg !147, !tbaa !16
  %xor153 = xor i32 %e.0246, %10, !dbg !148
  store i32 %xor153, ptr %arrayidx64, align 4, !dbg !149, !tbaa !16
  %xor155 = xor i32 %or137, %11, !dbg !150
  store i32 %xor155, ptr %arrayidx65, align 4, !dbg !151, !tbaa !16
  %xor157 = xor i32 %g.0248, %12, !dbg !152
  store i32 %xor157, ptr %arrayidx66, align 4, !dbg !153, !tbaa !16
  call void @llvm.lifetime.end.p0(ptr nonnull %w) #3, !dbg !154
  ret void, !dbg !155

for.body72:                                       ; preds = %for.cond.cleanup24, %if.end
  %indvars.iv259 = phi i64 [ 0, %for.cond.cleanup24 ], [ %indvars.iv.next260, %if.end ]
  %a.0252 = phi i32 [ %5, %for.cond.cleanup24 ], [ %add126, %if.end ]
  %b.0251 = phi i32 [ %6, %for.cond.cleanup24 ], [ %a.0252, %if.end ]
  %h.0249 = phi i32 [ %12, %for.cond.cleanup24 ], [ %g.0248, %if.end ]
  %g.0248 = phi i32 [ %11, %for.cond.cleanup24 ], [ %or137, %if.end ]
  %f.0247 = phi i32 [ %10, %for.cond.cleanup24 ], [ %e.0246, %if.end ]
  %e.0246 = phi i32 [ %9, %for.cond.cleanup24 ], [ %xor4.i241, %if.end ]
  %d.0245 = phi i32 [ %8, %for.cond.cleanup24 ], [ %c.0244, %if.end ]
  %c.0244 = phi i32 [ %7, %for.cond.cleanup24 ], [ %or134, %if.end ]
    #dbg_value(i32 %a.0252, !42, !DIExpression(), !62)
    #dbg_value(i32 %b.0251, !43, !DIExpression(), !62)
    #dbg_value(i64 %indvars.iv259, !50, !DIExpression(), !107)
    #dbg_value(i32 %h.0249, !49, !DIExpression(), !62)
    #dbg_value(i32 %g.0248, !48, !DIExpression(), !62)
    #dbg_value(i32 %f.0247, !47, !DIExpression(), !62)
    #dbg_value(i32 %e.0246, !46, !DIExpression(), !62)
    #dbg_value(i32 %d.0245, !45, !DIExpression(), !62)
    #dbg_value(i32 %c.0244, !44, !DIExpression(), !62)
  %cmp73 = icmp samesign ult i64 %indvars.iv259, 16, !dbg !156
  br i1 %cmp73, label %if.then, label %if.else, !dbg !158

if.then:                                          ; preds = %for.body72
    #dbg_value(i32 2043430169, !52, !DIExpression(), !159)
  %xor75 = xor i32 %b.0251, %c.0244, !dbg !160
  %xor76 = xor i32 %xor75, %a.0252, !dbg !162
    #dbg_value(i32 %xor76, !55, !DIExpression(), !159)
  %xor77 = xor i32 %f.0247, %e.0246, !dbg !163
  %xor78 = xor i32 %xor77, %g.0248, !dbg !164
    #dbg_value(i32 %xor78, !56, !DIExpression(), !159)
  br label %if.end, !dbg !165

if.else:                                          ; preds = %for.body72
    #dbg_value(i32 2055708042, !52, !DIExpression(), !159)
  %and79238 = or i32 %b.0251, %c.0244, !dbg !166
  %or80 = and i32 %a.0252, %and79238, !dbg !166
  %and81 = and i32 %b.0251, %c.0244, !dbg !168
  %or82 = or i32 %or80, %and81, !dbg !169
    #dbg_value(i32 %or82, !55, !DIExpression(), !159)
  %and83 = and i32 %f.0247, %e.0246, !dbg !170
  %not = xor i32 %e.0246, -1, !dbg !171
  %and84 = and i32 %g.0248, %not, !dbg !172
  %or85 = or i32 %and84, %and83, !dbg !173
    #dbg_value(i32 %or85, !56, !DIExpression(), !159)
  br label %if.end

if.end:                                           ; preds = %if.else, %if.then
  %t.0 = phi i32 [ 2043430169, %if.then ], [ 2055708042, %if.else ], !dbg !174
  %ff.0 = phi i32 [ %xor76, %if.then ], [ %or82, %if.else ], !dbg !174
  %gg.0 = phi i32 [ %xor78, %if.then ], [ %or85, %if.else ], !dbg !174
    #dbg_value(i32 %gg.0, !56, !DIExpression(), !159)
    #dbg_value(i32 %ff.0, !55, !DIExpression(), !159)
    #dbg_value(i32 %t.0, !52, !DIExpression(), !159)
  %or88 = tail call i32 @llvm.fshl.i32(i32 %a.0252, i32 %a.0252, i32 12), !dbg !175
  %add89 = add i32 %or88, %e.0246, !dbg !176
  %22 = trunc nuw nsw i64 %indvars.iv259 to i32, !dbg !177
  %or96 = tail call i32 @llvm.fshl.i32(i32 %t.0, i32 %t.0, i32 %22), !dbg !177
  %add97 = add i32 %add89, %or96, !dbg !178
  %or113 = tail call i32 @llvm.fshl.i32(i32 %add97, i32 %add97, i32 7), !dbg !179
    #dbg_value(i32 %or113, !57, !DIExpression(), !159)
  %xor117 = xor i32 %or113, %or88, !dbg !180
    #dbg_value(i32 %xor117, !58, !DIExpression(), !159)
  %add118 = add i32 %ff.0, %d.0245, !dbg !181
  %add119 = add i32 %add118, %xor117, !dbg !182
  %arrayidx121 = getelementptr inbounds nuw i32, ptr %w, i64 %indvars.iv259, !dbg !183
  %23 = load i32, ptr %arrayidx121, align 4, !dbg !183, !tbaa !16
  %arrayidx124 = getelementptr inbounds nuw i8, ptr %arrayidx121, i64 16, !dbg !184
  %24 = load i32, ptr %arrayidx124, align 4, !dbg !184, !tbaa !16
  %xor125 = xor i32 %24, %23, !dbg !185
  %add126 = add i32 %add119, %xor125, !dbg !186
    #dbg_value(i32 %add126, !59, !DIExpression(), !159)
  %add127 = add i32 %gg.0, %h.0249, !dbg !187
  %add128 = add i32 %add127, %or113, !dbg !188
  %add131 = add i32 %add128, %23, !dbg !189
    #dbg_value(i32 %add131, !60, !DIExpression(), !159)
    #dbg_value(i32 %c.0244, !45, !DIExpression(), !62)
  %or134 = tail call i32 @llvm.fshl.i32(i32 %b.0251, i32 %b.0251, i32 9), !dbg !190
    #dbg_value(i32 %or134, !44, !DIExpression(), !62)
    #dbg_value(i32 %a.0252, !43, !DIExpression(), !62)
    #dbg_value(i32 %add126, !42, !DIExpression(), !62)
    #dbg_value(i32 %g.0248, !49, !DIExpression(), !62)
  %or137 = tail call i32 @llvm.fshl.i32(i32 %f.0247, i32 %f.0247, i32 19), !dbg !191
    #dbg_value(i32 %or137, !48, !DIExpression(), !62)
    #dbg_value(i32 %e.0246, !47, !DIExpression(), !62)
    #dbg_value(i32 %add131, !192, !DIExpression(), !195)
  %or.i239 = tail call i32 @llvm.fshl.i32(i32 %add131, i32 %add131, i32 9), !dbg !197
  %or3.i240 = tail call i32 @llvm.fshl.i32(i32 %add131, i32 %add131, i32 17), !dbg !198
  %25 = xor i32 %or.i239, %or3.i240, !dbg !199
  %xor4.i241 = xor i32 %25, %add131, !dbg !199
    #dbg_value(i32 %xor4.i241, !46, !DIExpression(), !62)
  %indvars.iv.next260 = add nuw nsw i64 %indvars.iv259, 1, !dbg !200
    #dbg_value(i64 %indvars.iv.next260, !50, !DIExpression(), !107)
  %exitcond262.not = icmp eq i64 %indvars.iv.next260, 64, !dbg !201
  br i1 %exitcond262.not, label %for.cond.cleanup71, label %for.body72, !dbg !202, !llvm.loop !203
}

; Function Attrs: mustprogress nocallback nofree nosync nounwind willreturn memory(argmem: readwrite)
declare void @llvm.lifetime.start.p0(ptr captures(none)) #1

; Function Attrs: mustprogress nocallback nofree nosync nounwind willreturn memory(argmem: readwrite)
declare void @llvm.lifetime.end.p0(ptr captures(none)) #1

; Function Attrs: nocallback nocreateundeforpoison nofree nosync nounwind speculatable willreturn memory(none)
declare i32 @llvm.fshl.i32(i32, i32, i32) #2

attributes #0 = { nofree norecurse nosync nounwind memory(argmem: readwrite) uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+64bit,+cmov,+cx8,+fxsr,+idivq-to-divl,+macrofusion,+mmx,+nopl,+slow-3ops-lea,+slow-incdec,+sse,+sse2,+vzeroupper,+x87,-16bit-mode,-32bit-mode,-adx,-aes,-allow-light-256-bit,-amx-avx512,-amx-bf16,-amx-complex,-amx-fp16,-amx-fp8,-amx-int8,-amx-movrs,-amx-tf32,-amx-tile,-avx,-avx10.1,-avx10.2,-avx2,-avx512bf16,-avx512bitalg,-avx512bw,-avx512cd,-avx512dq,-avx512f,-avx512fp16,-avx512ifma,-avx512vbmi,-avx512vbmi2,-avx512vl,-avx512vnni,-avx512vp2intersect,-avx512vpopcntdq,-avxifma,-avxneconvert,-avxvnni,-avxvnniint16,-avxvnniint8,-bmi,-bmi2,-branch-hint,-branchfusion,-ccmp,-cf,-cldemote,-clflushopt,-clwb,-clzero,-cmpccxadd,-crc32,-cx16,-egpr,-enqcmd,-ermsb,-f16c,-false-deps-getmant,-false-deps-lzcnt-tzcnt,-false-deps-mulc,-false-deps-mullq,-false-deps-perm,-false-deps-popcnt,-false-deps-range,-fast-11bytenop,-fast-15bytenop,-fast-7bytenop,-fast-bextr,-fast-dpwssd,-fast-gather,-fast-hops,-fast-imm16,-fast-lzcnt,-fast-movbe,-fast-scalar-fsqrt,-fast-scalar-shift-masks,-fast-shld-rotate,-fast-variable-crosslane-shuffle,-fast-variable-perlane-shuffle,-fast-vector-fsqrt,-fast-vector-shift-masks,-faster-shift-than-shuffle,-fma,-fma4,-fsgsbase,-fsrm,-gfni,-harden-sls-ijmp,-harden-sls-ret,-hreset,-idivl-to-divb,-inline-asm-use-gpr32,-invpcid,-kl,-lea-sp,-lea-uses-ag,-lvi-cfi,-lvi-load-hardening,-lwp,-lzcnt,-movbe,-movdir64b,-movdiri,-movrs,-mwaitx,-ndd,-nf,-no-bypass-delay,-no-bypass-delay-blend,-no-bypass-delay-mov,-no-bypass-delay-shuffle,-pad-short-functions,-pclmul,-pconfig,-pku,-popcnt,-ppx,-prefer-128-bit,-prefer-256-bit,-prefer-legacy-setcc,-prefer-mask-registers,-prefer-movmsk-over-vtest,-prefer-no-gather,-prefer-no-scatter,-prefetchi,-prfchw,-ptwrite,-push2pop2,-raoint,-rdpid,-rdpru,-rdrnd,-rdseed,-retpoline,-retpoline-external-thunk,-retpoline-indirect-branches,-retpoline-indirect-calls,-rtm,-sahf,-sbb-dep-breaking,-serialize,-seses,-sgx,-sha,-sha512,-shstk,-slow-lea,-slow-pmaddwd,-slow-pmulld,-slow-pmullq,-slow-shld,-slow-two-mem-ops,-slow-unaligned-mem-16,-slow-unaligned-mem-32,-sm3,-sm4,-sse-unaligned-mem,-sse3,-sse4.1,-sse4.2,-sse4a,-ssse3,-tagged-globals,-tbm,-tsxldtrk,-tuning-fast-imm-vector-shift,-uintr,-use-glm-div-sqrt-costs,-use-slm-arith-costs,-usermsr,-vaes,-vpclmulqdq,-waitpkg,-wbnoinvd,-widekl,-xop,-xsave,-xsavec,-xsaveopt,-xsaves,-zu" "tune-cpu"="generic" }
attributes #1 = { mustprogress nocallback nofree nosync nounwind willreturn memory(argmem: readwrite) }
attributes #2 = { nocallback nocreateundeforpoison nofree nosync nounwind speculatable willreturn memory(none) }
attributes #3 = { nounwind }

!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!8, !9, !10, !11, !12, !13, !14}
!llvm.ident = !{!15}
!llvm.errno.tbaa = !{!16}

!0 = distinct !DICompileUnit(language: DW_LANG_C11, file: !1, producer: "clang version 22.1.8", isOptimized: true, runtimeVersion: 0, emissionKind: FullDebug, retainedTypes: !2, splitDebugInlining: false, nameTableKind: None)
!1 = !DIFile(filename: "D:\\Encryp\\ProjectEncryp\\testdata\\cfixtures/sm3.c", directory: "D:/Encryp/ProjectEncryp/testdata/cfixtures")
!2 = !{!3}
!3 = !DIDerivedType(tag: DW_TAG_typedef, name: "uint32_t", file: !4, line: 26, baseType: !5)
!4 = !DIFile(filename: "D:\\Encryp\\tools\\zig-dl\\zig-x86_64-windows-0.17.1\\lib\\libc\\include\\generic-glibc/bits/stdint-uintn.h", directory: "")
!5 = !DIDerivedType(tag: DW_TAG_typedef, name: "__uint32_t", file: !6, line: 42, baseType: !7)
!6 = !DIFile(filename: "D:\\Encryp\\tools\\zig-dl\\zig-x86_64-windows-0.17.1\\lib\\libc\\include\\generic-glibc/bits/types.h", directory: "")
!7 = !DIBasicType(name: "unsigned int", size: 32, encoding: DW_ATE_unsigned)
!8 = !{i32 7, !"Dwarf Version", i32 4}
!9 = !{i32 2, !"Debug Info Version", i32 3}
!10 = !{i32 1, !"wchar_size", i32 4}
!11 = !{i32 8, !"PIC Level", i32 2}
!12 = !{i32 7, !"uwtable", i32 2}
!13 = !{i32 7, !"frame-pointer", i32 2}
!14 = !{i32 7, !"debug-info-assignment-tracking", i1 true}
!15 = !{!"clang version 22.1.8"}
!16 = !{!17, !17, i64 0}
!17 = !{!"int", !18, i64 0}
!18 = !{!"omnipotent char", !19, i64 0}
!19 = !{!"Simple C/C++ TBAA"}
!20 = distinct !DISubprogram(name: "compress", scope: !21, file: !21, line: 8, type: !22, scopeLine: 8, flags: DIFlagPrototyped | DIFlagAllCallsDescribed, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !0, retainedNodes: !30, keyInstructions: true)
!21 = !DIFile(filename: "D:\\Encryp\\ProjectEncryp\\testdata\\cfixtures\\sm3.c", directory: "")
!22 = !DISubroutineType(types: !23)
!23 = !{null, !24, !25}
!24 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !3, size: 64)
!25 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !26, size: 64)
!26 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !27)
!27 = !DIDerivedType(tag: DW_TAG_typedef, name: "uint8_t", file: !4, line: 24, baseType: !28)
!28 = !DIDerivedType(tag: DW_TAG_typedef, name: "__uint8_t", file: !6, line: 38, baseType: !29)
!29 = !DIBasicType(name: "unsigned char", size: 8, encoding: DW_ATE_unsigned_char)
!30 = !{!31, !32, !33, !37, !40, !42, !43, !44, !45, !46, !47, !48, !49, !50, !52, !55, !56, !57, !58, !59, !60}
!31 = !DILocalVariable(name: "v", arg: 1, scope: !20, file: !21, line: 8, type: !24)
!32 = !DILocalVariable(name: "block", arg: 2, scope: !20, file: !21, line: 8, type: !25)
!33 = !DILocalVariable(name: "w", scope: !20, file: !21, line: 9, type: !34)
!34 = !DICompositeType(tag: DW_TAG_array_type, baseType: !3, size: 2176, elements: !35)
!35 = !{!36}
!36 = !DISubrange(count: 68)
!37 = !DILocalVariable(name: "i", scope: !38, file: !21, line: 10, type: !39)
!38 = distinct !DILexicalBlock(scope: !20, file: !21, line: 10, column: 5)
!39 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!40 = !DILocalVariable(name: "j", scope: !41, file: !21, line: 13, type: !39)
!41 = distinct !DILexicalBlock(scope: !20, file: !21, line: 13, column: 5)
!42 = !DILocalVariable(name: "a", scope: !20, file: !21, line: 15, type: !3)
!43 = !DILocalVariable(name: "b", scope: !20, file: !21, line: 15, type: !3)
!44 = !DILocalVariable(name: "c", scope: !20, file: !21, line: 15, type: !3)
!45 = !DILocalVariable(name: "d", scope: !20, file: !21, line: 15, type: !3)
!46 = !DILocalVariable(name: "e", scope: !20, file: !21, line: 15, type: !3)
!47 = !DILocalVariable(name: "f", scope: !20, file: !21, line: 15, type: !3)
!48 = !DILocalVariable(name: "g", scope: !20, file: !21, line: 15, type: !3)
!49 = !DILocalVariable(name: "h", scope: !20, file: !21, line: 15, type: !3)
!50 = !DILocalVariable(name: "j", scope: !51, file: !21, line: 16, type: !39)
!51 = distinct !DILexicalBlock(scope: !20, file: !21, line: 16, column: 5)
!52 = !DILocalVariable(name: "t", scope: !53, file: !21, line: 17, type: !3)
!53 = distinct !DILexicalBlock(scope: !54, file: !21, line: 16, column: 34)
!54 = distinct !DILexicalBlock(scope: !51, file: !21, line: 16, column: 5)
!55 = !DILocalVariable(name: "ff", scope: !53, file: !21, line: 17, type: !3)
!56 = !DILocalVariable(name: "gg", scope: !53, file: !21, line: 17, type: !3)
!57 = !DILocalVariable(name: "ss1", scope: !53, file: !21, line: 27, type: !3)
!58 = !DILocalVariable(name: "ss2", scope: !53, file: !21, line: 28, type: !3)
!59 = !DILocalVariable(name: "tt1", scope: !53, file: !21, line: 29, type: !3)
!60 = !DILocalVariable(name: "tt2", scope: !53, file: !21, line: 30, type: !3)
!61 = distinct !DIAssignID()
!62 = !DILocation(line: 0, scope: !20)
!63 = !DILocation(line: 9, column: 5, scope: !20)
!64 = !DILocation(line: 0, scope: !38)
!65 = !DILocation(line: 10, column: 5, scope: !38, atomGroup: 55, atomRank: 1)
!66 = !DILocation(line: 11, column: 35, scope: !67)
!67 = distinct !DILexicalBlock(scope: !38, file: !21, line: 10, column: 5)
!68 = !DILocation(line: 11, column: 27, scope: !67)
!69 = !{!18, !18, i64 0}
!70 = !DILocation(line: 11, column: 17, scope: !67)
!71 = !DILocation(line: 11, column: 40, scope: !67)
!72 = !DILocation(line: 11, column: 60, scope: !67)
!73 = !DILocation(line: 11, column: 50, scope: !67)
!74 = !DILocation(line: 11, column: 77, scope: !67)
!75 = !DILocation(line: 11, column: 47, scope: !67)
!76 = !DILocation(line: 12, column: 27, scope: !67)
!77 = !DILocation(line: 12, column: 17, scope: !67)
!78 = !DILocation(line: 12, column: 44, scope: !67)
!79 = !DILocation(line: 11, column: 84, scope: !67)
!80 = !DILocation(line: 12, column: 62, scope: !67)
!81 = !DILocation(line: 12, column: 52, scope: !67)
!82 = !DILocation(line: 12, column: 50, scope: !67, atomGroup: 4, atomRank: 2)
!83 = !DILocation(line: 11, column: 9, scope: !67)
!84 = !DILocation(line: 11, column: 14, scope: !67, atomGroup: 4, atomRank: 1)
!85 = !DILocation(line: 10, column: 30, scope: !67, atomGroup: 5, atomRank: 2)
!86 = !DILocation(line: 10, column: 23, scope: !67, atomGroup: 2, atomRank: 1)
!87 = !DILocation(line: 10, column: 5, scope: !38, atomGroup: 3, atomRank: 1)
!88 = distinct !{!88, !89, !90, !91}
!89 = !DILocation(line: 10, column: 5, scope: !38)
!90 = !DILocation(line: 12, column: 77, scope: !38)
!91 = !{!"llvm.loop.mustprogress"}
!92 = !DILocation(line: 15, column: 18, scope: !20, atomGroup: 13, atomRank: 2)
!93 = !DILocation(line: 15, column: 28, scope: !20)
!94 = !DILocation(line: 15, column: 28, scope: !20, atomGroup: 14, atomRank: 2)
!95 = !DILocation(line: 15, column: 38, scope: !20)
!96 = !DILocation(line: 15, column: 38, scope: !20, atomGroup: 15, atomRank: 2)
!97 = !DILocation(line: 15, column: 48, scope: !20)
!98 = !DILocation(line: 15, column: 48, scope: !20, atomGroup: 16, atomRank: 2)
!99 = !DILocation(line: 15, column: 58, scope: !20)
!100 = !DILocation(line: 15, column: 58, scope: !20, atomGroup: 17, atomRank: 2)
!101 = !DILocation(line: 15, column: 68, scope: !20)
!102 = !DILocation(line: 15, column: 68, scope: !20, atomGroup: 18, atomRank: 2)
!103 = !DILocation(line: 15, column: 78, scope: !20)
!104 = !DILocation(line: 15, column: 78, scope: !20, atomGroup: 19, atomRank: 2)
!105 = !DILocation(line: 15, column: 88, scope: !20)
!106 = !DILocation(line: 15, column: 88, scope: !20, atomGroup: 20, atomRank: 2)
!107 = !DILocation(line: 0, scope: !51)
!108 = !DILocation(line: 16, column: 5, scope: !51, atomGroup: 59, atomRank: 1)
!109 = !DILocation(line: 0, scope: !41)
!110 = !DILocation(line: 14, column: 19, scope: !111)
!111 = distinct !DILexicalBlock(scope: !41, file: !21, line: 13, column: 5)
!112 = !DILocation(line: 14, column: 31, scope: !111)
!113 = !DILocation(line: 14, column: 29, scope: !111)
!114 = !DILocation(line: 14, column: 47, scope: !111)
!115 = !DILocation(line: 14, column: 42, scope: !111)
!116 = !DILocation(line: 14, column: 40, scope: !111)
!117 = !DILocalVariable(name: "x", arg: 1, scope: !118, file: !21, line: 6, type: !3)
!118 = distinct !DISubprogram(name: "p1", scope: !21, file: !21, line: 6, type: !119, scopeLine: 6, flags: DIFlagPrototyped | DIFlagAllCallsDescribed, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition | DISPFlagOptimized, unit: !0, retainedNodes: !121, keyInstructions: true)
!119 = !DISubroutineType(types: !120)
!120 = !{!3, !3}
!121 = !{!117}
!122 = !DILocation(line: 0, scope: !118, inlinedAt: !123)
!123 = distinct !DILocation(line: 14, column: 16, scope: !111)
!124 = !DILocation(line: 6, column: 45, scope: !118, inlinedAt: !123)
!125 = !DILocation(line: 6, column: 59, scope: !118, inlinedAt: !123)
!126 = !DILocation(line: 14, column: 69, scope: !111)
!127 = !DILocation(line: 14, column: 64, scope: !111)
!128 = !DILocation(line: 14, column: 85, scope: !111)
!129 = !DILocation(line: 6, column: 57, scope: !118, inlinedAt: !123, atomGroup: 1, atomRank: 2)
!130 = !DILocation(line: 14, column: 83, scope: !111, atomGroup: 10, atomRank: 2)
!131 = !DILocation(line: 14, column: 14, scope: !111, atomGroup: 10, atomRank: 1)
!132 = !DILocation(line: 13, column: 31, scope: !111, atomGroup: 11, atomRank: 2)
!133 = !DILocation(line: 13, column: 24, scope: !111, atomGroup: 8, atomRank: 1)
!134 = !DILocation(line: 13, column: 5, scope: !41, atomGroup: 9, atomRank: 1)
!135 = distinct !{!135, !136, !137, !91}
!136 = !DILocation(line: 13, column: 5, scope: !41)
!137 = !DILocation(line: 14, column: 92, scope: !41)
!138 = !DILocation(line: 40, column: 10, scope: !20, atomGroup: 45, atomRank: 2)
!139 = !DILocation(line: 40, column: 10, scope: !20, atomGroup: 45, atomRank: 1)
!140 = !DILocation(line: 40, column: 21, scope: !20, atomGroup: 46, atomRank: 2)
!141 = !DILocation(line: 40, column: 21, scope: !20, atomGroup: 46, atomRank: 1)
!142 = !DILocation(line: 40, column: 32, scope: !20, atomGroup: 47, atomRank: 2)
!143 = !DILocation(line: 40, column: 32, scope: !20, atomGroup: 47, atomRank: 1)
!144 = !DILocation(line: 40, column: 43, scope: !20, atomGroup: 48, atomRank: 2)
!145 = !DILocation(line: 40, column: 43, scope: !20, atomGroup: 48, atomRank: 1)
!146 = !DILocation(line: 40, column: 54, scope: !20, atomGroup: 49, atomRank: 2)
!147 = !DILocation(line: 40, column: 54, scope: !20, atomGroup: 49, atomRank: 1)
!148 = !DILocation(line: 40, column: 65, scope: !20, atomGroup: 50, atomRank: 2)
!149 = !DILocation(line: 40, column: 65, scope: !20, atomGroup: 50, atomRank: 1)
!150 = !DILocation(line: 40, column: 76, scope: !20, atomGroup: 51, atomRank: 2)
!151 = !DILocation(line: 40, column: 76, scope: !20, atomGroup: 51, atomRank: 1)
!152 = !DILocation(line: 40, column: 87, scope: !20, atomGroup: 52, atomRank: 2)
!153 = !DILocation(line: 40, column: 87, scope: !20, atomGroup: 52, atomRank: 1)
!154 = !DILocation(line: 41, column: 1, scope: !20)
!155 = !DILocation(line: 41, column: 1, scope: !20, atomGroup: 53, atomRank: 1)
!156 = !DILocation(line: 18, column: 15, scope: !157, atomGroup: 24, atomRank: 2)
!157 = distinct !DILexicalBlock(scope: !53, file: !21, line: 18, column: 13)
!158 = !DILocation(line: 18, column: 15, scope: !157, atomGroup: 24, atomRank: 1)
!159 = !DILocation(line: 0, scope: !53)
!160 = !DILocation(line: 20, column: 20, scope: !161)
!161 = distinct !DILexicalBlock(scope: !157, file: !21, line: 18, column: 21)
!162 = !DILocation(line: 20, column: 24, scope: !161, atomGroup: 26, atomRank: 2)
!163 = !DILocation(line: 21, column: 20, scope: !161)
!164 = !DILocation(line: 21, column: 24, scope: !161, atomGroup: 27, atomRank: 2)
!165 = !DILocation(line: 22, column: 9, scope: !161)
!166 = !DILocation(line: 24, column: 26, scope: !167)
!167 = distinct !DILexicalBlock(scope: !157, file: !21, line: 22, column: 16)
!168 = !DILocation(line: 24, column: 41, scope: !167)
!169 = !DILocation(line: 24, column: 36, scope: !167, atomGroup: 29, atomRank: 2)
!170 = !DILocation(line: 25, column: 21, scope: !167)
!171 = !DILocation(line: 25, column: 29, scope: !167)
!172 = !DILocation(line: 25, column: 32, scope: !167)
!173 = !DILocation(line: 25, column: 26, scope: !167, atomGroup: 30, atomRank: 2)
!174 = !DILocation(line: 0, scope: !157)
!175 = !DILocation(line: 27, column: 29, scope: !53)
!176 = !DILocation(line: 27, column: 41, scope: !53)
!177 = !DILocation(line: 27, column: 47, scope: !53)
!178 = !DILocation(line: 27, column: 45, scope: !53)
!179 = !DILocation(line: 27, column: 24, scope: !53, atomGroup: 31, atomRank: 2)
!180 = !DILocation(line: 28, column: 28, scope: !53, atomGroup: 32, atomRank: 2)
!181 = !DILocation(line: 29, column: 27, scope: !53)
!182 = !DILocation(line: 29, column: 31, scope: !53)
!183 = !DILocation(line: 29, column: 40, scope: !53)
!184 = !DILocation(line: 29, column: 47, scope: !53)
!185 = !DILocation(line: 29, column: 45, scope: !53)
!186 = !DILocation(line: 29, column: 37, scope: !53, atomGroup: 33, atomRank: 2)
!187 = !DILocation(line: 30, column: 27, scope: !53)
!188 = !DILocation(line: 30, column: 31, scope: !53)
!189 = !DILocation(line: 30, column: 37, scope: !53, atomGroup: 34, atomRank: 2)
!190 = !DILocation(line: 32, column: 13, scope: !53, atomGroup: 36, atomRank: 2)
!191 = !DILocation(line: 36, column: 13, scope: !53, atomGroup: 40, atomRank: 2)
!192 = !DILocalVariable(name: "x", arg: 1, scope: !193, file: !21, line: 5, type: !3)
!193 = distinct !DISubprogram(name: "p0", scope: !21, file: !21, line: 5, type: !119, scopeLine: 5, flags: DIFlagPrototyped | DIFlagAllCallsDescribed, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition | DISPFlagOptimized, unit: !0, retainedNodes: !194, keyInstructions: true)
!194 = !{!192}
!195 = !DILocation(line: 0, scope: !193, inlinedAt: !196)
!196 = distinct !DILocation(line: 38, column: 13, scope: !53)
!197 = !DILocation(line: 5, column: 45, scope: !193, inlinedAt: !196)
!198 = !DILocation(line: 5, column: 58, scope: !193, inlinedAt: !196)
!199 = !DILocation(line: 5, column: 56, scope: !193, inlinedAt: !196, atomGroup: 1, atomRank: 2)
!200 = !DILocation(line: 16, column: 30, scope: !54, atomGroup: 43, atomRank: 2)
!201 = !DILocation(line: 16, column: 23, scope: !54, atomGroup: 22, atomRank: 1)
!202 = !DILocation(line: 16, column: 5, scope: !51, atomGroup: 23, atomRank: 1)
!203 = distinct !{!203, !204, !205, !91}
!204 = !DILocation(line: 16, column: 5, scope: !51)
!205 = !DILocation(line: 39, column: 5, scope: !51)
