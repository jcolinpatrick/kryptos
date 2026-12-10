// Independent F1k enumerator. A bitmap records actual rotated word projections,
// with no hashes or false negatives. An inconclusive lookup goes to the Python join.
#include <algorithm>
#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <numeric>
#include <stdexcept>
#include <string>
#include <vector>
#include <omp.h>
using namespace std;
using Byte = uint8_t;
using Crib = array<Byte,24>;
using Stage = array<Byte,97>;
using Word = array<Byte,50>;
const string KA = "KRYPTOSABCDEFGHIJLMNQUVWXZ";
int mod(int v) { int r=v%26; return r<0 ? r+26 : r; }
int pop(int mask) {return __builtin_popcount(unsigned(mask));}
void require(bool ok, const char *msg) {if (!ok) throw runtime_error(msg);}

struct Pattern {
    array<int,5> pos{};
    int k=0;
    vector<uint64_t> bits;
};
struct Shape {int id=-1; array<Byte,5> pos{};};
struct Length {
    vector<Word> words;
    // By (cyclic separation, required difference), one bit per starting
    // position in each dictionary word. Words and their phases stay distinct.
    vector<vector<uint16_t>> phases;
    vector<Pattern> patterns;
    vector<Shape> shape;
    vector<vector<uint16_t>> sub;
};

int projection(const Byte *v, const Byte *pos, int k) {
    int h=0;
    for(int j=1;j<k;j++) h=26*h+mod(v[pos[j]]-v[pos[0]]);
    return h;
}
void build(int p, Length &idx) {
    int size=1<<p, full=size-1;
    idx.phases.resize(p*26);
    for (int lag=1;lag<p;lag++) {
        for (int d=0;d<26;d++) idx.phases[lag*26+d].resize(idx.words.size());
        for (size_t k=0;k<idx.words.size();k++) {
            const auto &w=idx.words[k];
            for (int j=0;j<p;j++) idx.phases[26*lag+mod(w[j+lag]-w[j])][k] |= 1u<<j;
        }
    }
    idx.shape.resize(size);
    idx.sub.resize(size);
    for(int mask=1;mask<size;mask++) {
        int k=pop(mask);
        if(k<2 || k>5) continue;
        // Rotate the mask to its smallest integer representative. Position
        // maps back to the query indices even for rotationally symmetric masks.
        int canonical=mask, shift=0;
        for(int t=1;t<p;t++) {
            int rotated=((mask>>t)|(mask<<(p-t)))&full;
            if(rotated<canonical) {canonical=rotated;shift=t;}
        }
        auto &ref=idx.shape[mask];
        if(canonical==mask) {
            ref.id=idx.patterns.size(); Pattern pat;
            pat.k=k;
            for(int j=0,n=0;j<p;j++) if(mask&(1<<j)) pat.pos[n++]=j;
            int bins=1; for(int j=1;j<k;j++) bins*=26;
            pat.bits.resize((bins+63)/64);
            idx.patterns.push_back(std::move(pat));
        } else ref.id=idx.shape[canonical].id;
        const auto &pat=idx.patterns[ref.id];
        for(int j=0;j<k;j++) ref.pos[j]=(pat.pos[j]+shift)%p;
    }
    for(auto &pat:idx.patterns) {
        for(const auto &w:idx.words) for(int offset=0;offset<p;offset++) {
            int h=0, anchor=w[offset+pat.pos[0]];
            for(int j=1;j<pat.k;j++) h=26*h+mod(w[offset+pat.pos[j]]-anchor);
            pat.bits[h>>6]|=uint64_t(1)<<(h&63);
        }
    }
    for(int mask=1;mask<size;mask++) {
        int k=min(5,pop(mask));
        if(k<2) continue;
        for(int sub=mask;sub;sub=(sub-1)&mask) if(pop(sub)==k)
            idx.sub[mask].push_back(sub);
    }
}

vector<Length> index_words(const string &path) {
    ifstream in(path); require(bool(in),"word list unavailable");
    vector<Length> out(26); string s;
    while(in>>s) {
        int p=s.size(); require(p>=3 && p<=25,"dictionary length");
        Word w{};
        for(int i=0;i<2*p;i++) {auto k=KA.find(s[i%p]); require(k<26,"alphabet");w[i]=k;}
        out[p].words.push_back(w);
    }
    #pragma omp parallel for schedule(dynamic,1)
    for(int p=15;p>=3;p--) build(p,out[p]);
    return out;
}

struct Components {
    int parent[30], delta[30];
    int root(int &node) const {
        int v=0;
        while(parent[node]!=node) {v+=delta[node];node=parent[node];}
        return v;
    }
};
bool consistent(const Byte *a,const Byte *b,const Byte *d,int n,int p,int q,Components &g) {
    for(int i=0;i<p+q;i++) g.parent[i]=i;
    for(int i=0;i<n;i++) {
        // Nodes represent A and negative B, hence Va - Vb = d mod 26.
        int u=a[i],v=p+b[i],du=g.root(u),dv=g.root(v);
        int shift=mod(d[i]-du+dv);
        if(u==v) { if(shift) return false; }
        else {g.parent[u]=v; g.delta[u]=shift;}
    }
    return true;
}
bool compatible_layer(const Length &idx,const int *masks,const Byte *v,int nodes) {
    for(int u=0;u<nodes;u++) if(masks[u]) {
        for(int subset:idx.sub[masks[u]]) {
            const auto &sh=idx.shape[subset]; const auto &pat=idx.patterns[sh.id];
            int h=projection(v,sh.pos.data(),pat.k);
            if(!(pat.bits[h>>6]&(uint64_t(1)<<(h&63)))) return false;
        }
    }
    return true;
}
bool layer_has_word(int p,const Length &idx,const int *masks,const Byte *v,int nodes) {
    struct Constraint {const uint16_t *bits; int anchor;};
    array<Constraint,15> constraints;
    int n=0;
    for(int u=0;u<nodes;u++) if(masks[u]) {
        int group=masks[u], a=__builtin_ctz(unsigned(group));
        for(group &= group-1;group;group &= group-1) {
            int b=__builtin_ctz(unsigned(group));
            int d=mod(v[b]-v[a]);
            constraints[n++]={idx.phases[26*(b-a)+d].data(),a};
        }
    }
    if(n==0) return !idx.words.empty();
    const uint32_t all=(1u<<p)-1;
    for(size_t k=0;k<idx.words.size();k++) {
        uint32_t phases=all;
        for(int j=0;j<n && phases;j++) {
            auto [bits,a]=constraints[j];
            uint32_t valid=bits[k];
            // A phase t reads word[(t+a)%p] at anchor a.
            phases &= (valid>>a)|(valid<<(p-a));
        }
        if(phases) return true;
    }
    return false;
}
// 0 inconsistent, 1 projection rejection, 2 whole-layer word rejection,
// 3 requires the two-layer join (also used for every consistent single layer).
int decide(const Byte *a,const Byte *b,const Byte *d,int n,int p,int q,const vector<Length> &idx) {
    if(!q) {
        int val[26];fill_n(val,p,-1);
        for(int i=0;i<n;i++) {
            if(val[a[i]]<0) val[a[i]]=d[i];
            else if(val[a[i]]!=d[i]) return 0;
        }
        return 3;
    }
    Components g;
    if(!consistent(a,b,d,n,p,q,g)) return 0;
    int left[30]{},right[30]{};
    Byte va[15]{},vb[15]{};
    for(int i=0;i<n;i++) {
        int u=a[i],v=p+b[i];
        va[a[i]]=mod(g.root(u));vb[b[i]]=mod(-g.root(v));
        left[u]|=1<<a[i];right[v]|=1<<b[i];
    }
    if(!compatible_layer(idx[p],left,va,p+q) || !compatible_layer(idx[q],right,vb,p+q)) return 1;
    if(!layer_has_word(p,idx[p],left,va,p+q) || !layer_has_word(q,idx[q],right,vb,p+q)) return 2;
    return 3;
}

struct Spec {int f,p,g,q;};
vector<Spec> systems() {
    vector<Spec> s;
    for(int f=0;f<3;f++) for(int p=3;p<=25;p++) s.push_back({f,p,f,0});
    for(int f=0;f<3;f++) for(int p=3;p<=15;p++) for(int q=p;q<=15;q++) s.push_back({f,p,f,q});
    for(int f=0;f<3;f++) for(int g=f+1;g<3;g++)
        for(int p=3;p<=15;p++) for(int q=3;q<=15;q++) s.push_back({f,p,g,q});
    require(s.size()==849,"system count");
    return s;
}
vector<Stage> stages(int w,int up) {
    vector<Stage> result; vector<int> key(w);iota(key.begin(),key.end(),0);
    do {
        Stage m;int j=0;
        for(int c:key) {
            vector<int> col;
            for(int r=c;r<97;r+=w) col.push_back(r);
            if(up) reverse(col.begin(),col.end());
            for(int x:col) m[x]=j++;
        }
        result.push_back(m);
    } while(next_permutation(key.begin(),key.end()));
    return result;
}

struct Task {int w,d,k,v,e;};
struct Pending {int w,d,k,v,e,l,s;};
void run(const vector<Length> &idx,const string &fixture,const string &folder,const vector<int> &only) {
    string ct,pt; ifstream in(fixture); in>>ct>>pt;
    require(ct.size()==97 && pt.size()==97,"fixture length");
    Crib pos,plain;int n=0;
    for(int i=0;i<97;i++) if(pt[i]!='.') {
        require(n<24 && KA.find(pt[i])<26,"crib");pos[n]=i;plain[n++]=KA.find(pt[i]);
    }
    require(n==24,"crib length");
    array<Byte,97> cipher;
    for(int i=0;i<97;i++) {require(KA.find(ct[i])<26,"cipher");cipher[i]=KA.find(ct[i]);}
    vector<Stage> maps[8][2];
    for(int w=2;w<=7;w++) for(int d=0;d<2;d++) maps[w][d]=stages(w,d);
    const auto specs=systems();vector<Task> tasks;
    for(int w=2;w<=4;w++) for(int d=0;d<2;d++) for(int k=0;k<int(maps[w][d].size());k++)
        for(int v=2;v<=7;v++) for(int e=0;e<2;e++) tasks.push_back({w,d,k,v,e});
    // Larger jobs first; each task accumulates private integer counters.
    stable_sort(tasks.begin(),tasks.end(),[](Task a,Task b){return a.v>b.v;});
    vector<uint64_t> counts(3*2*6*2*849),passed_counts(counts.size()),pending_counts(counts.size());
    vector<Pending> pending;
    #pragma omp parallel for schedule(dynamic,1)
    for(size_t t=0;t<tasks.size();t++) {
        const auto [w,d,k,v,e]=tasks[t];
        if(!only.empty() && (w!=only[0] || d!=only[1] || k!=only[2] || v!=only[3] || e!=only[4])) continue;
        array<uint32_t,849> co{},passed{},pc{};
        vector<Pending> left; Crib res[3][26]{}, diff;
        for(int l=0;l<int(maps[v][e].size());l++) {
            if(!only.empty() && l!=only[5]) continue;
            for(int i=0;i<n;i++) {
                int x=pos[i], y=maps[w][d][k][x], z=maps[v][e][l][y];
                diff[i]=mod(cipher[z]-plain[i]);
                for(int p=3;p<=25;p++) {
                    res[0][p][i]=x%p;res[1][p][i]=y%p;res[2][p][i]=z%p;
                }
            }
            for(int j=0;j<int(specs.size());j++) {
                const auto [f,p,g,q]=specs[j];
                int status=decide(res[f][p].data(),res[g][q].data(),diff.data(),n,p,q,idx);
                co[j]+=status>0;
                passed[j]+=status>=2;
                if(status==3) {pc[j]++;left.push_back({w,d,k,v,e,l,j});}
            }
        }
        size_t base=((((w-2)*2+d)*6+v-2)*2+e)*849;
        #pragma omp critical
        {
            for(int j=0;j<849;j++) {counts[base+j]+=co[j];passed_counts[base+j]+=passed[j];pending_counts[base+j]+=pc[j];}
            pending.insert(pending.end(),left.begin(),left.end());
        }
    }
    ofstream bins(folder+"/counts.bin",ios::binary);
    bins.write(reinterpret_cast<const char*>(counts.data()),counts.size()*sizeof(uint64_t));
    bins.write(reinterpret_cast<const char*>(passed_counts.data()),passed_counts.size()*sizeof(uint64_t));
    bins.write(reinterpret_cast<const char*>(pending_counts.data()),pending_counts.size()*sizeof(uint64_t));
    ofstream rows(folder+"/pending.txt");
    for(auto [w,d,k,v,e,l,s]:pending) rows<<w<<' '<<d<<' '<<k<<' '<<v<<' '<<e<<' '<<l<<' '<<s<<'\n';
    require(bool(bins)&&bool(rows),"output failure");
}

int main(int argc,char **argv) {
    try {
        require(argc>=5,"mode words threads input [output]");
        omp_set_num_threads(stoi(argv[3]));
        auto idx=index_words(argv[2]);
        if(string(argv[1])=="query") {
            ifstream input(argv[4]);require(bool(input),"query file");int n,p,q;
            while(input>>n>>p>>q) {
                Crib a,b,d;require(n>0&&n<=24,"query length");
                require(p>=3 && ((q==0 && p<=25) || (p<=15 && q>=3 && q<=15)),"period");
                for(int i=0;i<n;i++) {
                    int x,y,z;input>>x>>y>>z;
                    require(bool(input) && x>=0 && x<p && y>=0 && y<max(1,q) && z>=0 && z<26,"equation");
                    a[i]=x;b[i]=y;d[i]=z;
                }
                cout<<decide(a.data(),b.data(),d.data(),n,p,q,idx)<<'\n';
            }
        } else {
            vector<int> only;
            if(string(argv[1])=="plant" && argc==12) for(int i=6;i<12;i++) only.push_back(stoi(argv[i]));
            else require(argc==6 && string(argv[1])=="run","bad mode");
            run(idx,argv[4],argv[5],only);
        }
    } catch(const exception &e) {cerr<<e.what()<<'\n';return 1;}
}
