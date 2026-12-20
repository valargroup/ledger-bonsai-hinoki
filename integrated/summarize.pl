use strict;
use warnings;
use List::Util qw(min max);
sub med {
    my @x=sort {$a<=>$b} @_;
    die "Expected 5 samples" unless @x==5;
    return $x[2];
}
print "variant,binary_bits,relation_bits,data_words,excess_words,domain,verify_median_ms,verify_min_ms,verify_max_ms,prove_median_ms,prove_min_ms,prove_max_ms,projection_ms,key_MiB,warm_MiB,proof_B\n";
die "Usage: perl summarize.pl SAMPLES [variant ...]\n" unless @ARGV;
my $root = shift;
my @variants = @ARGV ? @ARGV : qw(
    base csa-min-fold fast-base-fold inline-csa-min-fold arx-base-fold
    arx-csa-min-fold arx-ripple-min-fold repeat-base repeat-arx-base-fold
    fast-only reuse-fold control23 control24
);
for my $dir (@variants) {
    open my $f,'<',"$root/$dir.log" or die "$dir $!";
    my ($ok,$verified,$hash,$forced,$single,$bits,$binary,$words,$dom,$ret,@v,@p,@proj,@mem,@size);
    my $label=$dir=~/^control/ ? 'base':'joint';
    while(<$f>){
        chomp;
        $ok++ if /test result: ok. 1 passed/;
        $verified++ if /^checks,$label,1,ok/;
        $single++ if /single,2,multicore_off,projection_workers=1/;
        $hash++ if /^hashes,false,339,58/;
        $forced++ if /^rejected_nonzero_forced,2/;
        my @x=split /,/;
        if(/^size,$label,2,16,/) {($bits,$binary,$words,$dom)=@x[4..7]}
        if(/^prove,$label,[1-5],/){push @p,$x[3];push @size,$x[4];}
        if(/^verify,$label,1,trimmed,/){push @v,$x[5];push @proj,$x[6]/1e6;}
        if(/^scratch,$label,1,trimmed,/){push @mem,$x[5];}
        if(/^heap,$label,/){$ret=$x[-1]}
    }
    die "Failed $dir" unless $ok && $verified && $single && ($label eq 'base'||($hash && $forced)) && @mem==3 && $ret;
    print join(",",$dir,$binary,$bits,$words,max(0,$words-63488),"2^".int(.5+log($dom*128)/log(2)),(map {sprintf "%.2f",$_} (med(@v),min(@v),max(@v),med(@p),min(@p),max(@p),med(@proj),$ret/1048576,($ret+max(@mem))/1048576)),med(@size)),"\n";
}
