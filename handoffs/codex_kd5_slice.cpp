// Reuse the unmodified Codex route, modular graph and dictionary primitives.
#include "codex_kd4_slice.cpp"

namespace kd5 {
const string AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
constexpr int classes = 8, one = 69, ns = 849;
using Index = array<vector<Length>,2>;
using Layers = array<array<Byte,15>,2>;
using Routes = array<array<vector<Stage>,2>,8>;
using Hist = array<uint64_t,16>;

int candidates(int cls, bool two) {
    int bits=0;
    for(int a=0;a<4;a++) for(int b=0;b<(two?4:1);b++) {
        bool allowed=!(cls%2 && a%2 && (!two || b%2));
        if(allowed) bits |= 1<<(two ? 4*a+b : a);
    }
    return bits;
}
int pairs(int left,int right,int allowed) {
    int bits=0;
    for(int a=0;a<4;a++) if(left & (1<<a)) bits |= right<<(4*a);
    return bits & allowed;
}
int layer_mask(const Index &idx,int p,const int *groups,const Layers &v,int nodes,
               int eligible,bool whole_word) {
    int mask=0;
    for(int var=0;var<4;var++) if(eligible & (1<<var)) {
        const auto &dict=idx[var/2][p];
        auto values=v[var%2].data(); // negate required differences for a negative key
        bool ok=whole_word ? layer_has_word(p,dict,groups,values,nodes)
                           : compatible_layer(dict,groups,values,nodes);
        if(ok) mask |= 1<<var;
    }
    return mask;
}

struct Verdict {bool cons=false; int projected=0, pending=0;};
Verdict evaluate(const Crib &a,const Crib &b,const Crib &d,int n,const Spec &sp,
                 const Index &idx,int allowed) {
    if(!sp.q) {
        int val[26]; fill_n(val,sp.p,-1);
        for(int i=0;i<n;i++) {
            if(val[a[i]]>=0 && val[a[i]]!=d[i]) return {};
            val[a[i]]=d[i];
        }
        return {true,allowed,allowed};
    }
    int p=sp.p, q=sp.q;
    Components graph;
    if(!consistent(a.data(),b.data(),d.data(),n,p,q,graph)) return {};
    int group_a[30]{},group_b[30]{};
    Layers va{},vb{};
    for(int i=0;i<n;i++) {
        int u=a[i], v=p+b[i];
        int x=mod(graph.root(u)), y=mod(-graph.root(v));
        va[0][a[i]]=x; va[1][a[i]]=mod(-x);
        vb[0][b[i]]=y; vb[1][b[i]]=mod(-y);
        group_a[u] |= 1<<a[i];
        group_b[v] |= 1<<b[i];
    }
    int ma=layer_mask(idx,p,group_a,va,p+q,15,false);
    if(!ma) return {true,0,0};
    int mb=layer_mask(idx,q,group_b,vb,p+q,15,false);
    int initial=pairs(ma,mb,allowed);
    if(!initial) return {true,0,0};
    ma=layer_mask(idx,p,group_a,va,p+q,ma,true);
    if(!pairs(ma,mb,allowed)) return {true,initial,0};
    mb=layer_mask(idx,q,group_b,vb,p+q,mb,true);
    return {true,initial,pairs(ma,mb,allowed)};
}

struct Fixture {
    int n=0;
    Crib pos{}, pt[2]{};
    array<Byte,97> ct[2]{};
    Fixture(const string &cipher,const string &cribs) {
        require(cipher.size()==97 && cribs.size()==97,"fixture length");
        for(int i=0;i<97;i++) {
            require(AZ.find(cipher[i])<26,"cipher letter");
            ct[0][i]=KA.find(cipher[i]);ct[1][i]=AZ.find(cipher[i]);
            if(cribs[i]!='.') {
                require(n<24 && AZ.find(cribs[i])<26,"crib");
                pos[n]=i;pt[0][n]=KA.find(cribs[i]);pt[1][n++]=AZ.find(cribs[i]);
            }
        }
        require(n>0,"empty fixture");
    }
};
struct Equations {
    Crib res[3][26]{}, residual[classes]{};
    void load(const Fixture &in,const Stage &m1,const Stage &m2) {
        for(int i=0;i<in.n;i++) {
            int x=in.pos[i], y=m1[x], z=m2[y];
            for(int p=3;p<=25;p++) {
                res[0][p][i]=x%p;res[1][p][i]=y%p;res[2][p][i]=z%p;
            }
            constexpr int text_pairs[4][2]={{0,0},{1,1},{0,1},{1,0}};
            for(int k=0;k<4;k++) {
                int c=in.ct[text_pairs[k][0]][z], v=in.pt[text_pairs[k][1]][i];
                residual[2*k][i]=mod(c-v);
                residual[2*k+1][i]=mod(c+v);
            }
        }
    }
    Verdict test(const Spec &s,int cls,int n,const Index &idx,int allowed) const {
        return evaluate(res[s.f][s.p],res[s.g][s.q],residual[cls],n,s,idx,allowed);
    }
};
void probes(const Routes &maps,const vector<Spec> &spec,const Index &idx,
            const string &input,const string &output) {
    ifstream file(input);
    ofstream out(output);
    require(bool(file) && bool(out),"probe files");
    int c,w,d,k,v,e,l,j;string ct,pt;
    while(file>>c>>w>>d>>k>>v>>e>>l>>j>>ct>>pt) {
        require(c>=0 && c<classes && j>=0 && j<(c<4?ns:one),"probe class/system");
        Fixture in(ct,pt);Equations eq;
        eq.load(in,maps.at(w).at(d).at(k),maps.at(v).at(e).at(l));
        auto got=eq.test(spec[j],c,in.n,idx,candidates(c,spec[j].q!=0));
        out<<got.cons<<' '<<got.projected<<' '<<got.pending<<'\n';
    }
    require(file.eof() && bool(out),"probe parsing or write");
}
struct Event {int cls,w,d,k,v,e,l,j,mask;};
void tally(Hist &hist,int mask) {
    for(;mask;mask&=mask-1) hist[__builtin_ctz(unsigned(mask))]++;
}
void sweep(const Routes &maps,const vector<Spec> &spec,const Index &idx,
           const string &input,const string &folder) {
    ifstream file(input);string ct,pt;file>>ct>>pt;
    Fixture in(ct,pt);require(in.n==24,"K4 crib count");
    vector<Task> tasks;
    for(int v=7;v>=2;v--) for(int w=2;w<=4;w++) for(int d=0;d<2;d++)
        for(int k=0;k<int(maps[w][d].size());k++) for(int e=0;e<2;e++)
            tasks.push_back({w,d,k,v,e});
    constexpr int cells=3*2*6*2;
    vector<uint64_t> counts(classes*cells*ns),routes(cells);
    array<Hist,classes> projected{},pending{};
    vector<Event> emissions;
    int allowed[classes][2];
    for(int c=0;c<classes;c++) for(int two=0;two<=1;two++) allowed[c][two]=candidates(c,two);
    #pragma omp parallel for schedule(dynamic,1)
    for(size_t task=0;task<tasks.size();task++) {
        auto [w,d,k,v,e]=tasks[task];
        uint32_t co[classes][ns]{};
        array<Hist,classes> pp{},pj{};
        vector<Event> rows; Equations eq;
        for(int l=0;l<int(maps[v][e].size());l++) {
            eq.load(in,maps[w][d][k],maps[v][e][l]);
            for(int c=0;c<classes;c++) for(int j=0;j<(c<4?ns:one);j++) {
                auto s=spec[j]; auto out=eq.test(s,c,in.n,idx,allowed[c][s.q!=0]);
                co[c][j]+=out.cons;
                if(s.q) {tally(pp[c],out.projected);tally(pj[c],out.pending);}
                if(out.pending) rows.push_back({c,w,d,k,v,e,l,j,out.pending});
            }
        }
        int cell=(((w-2)*2+d)*6+(v-2))*2+e;
        #pragma omp critical
        {
            routes[cell]+=maps[v][e].size();
            for(int c=0;c<classes;c++) {
                for(int j=0;j<ns;j++) counts[(c*cells+cell)*ns+j]+=co[c][j];
                for(int i=0;i<16;i++) {projected[c][i]+=pp[c][i];pending[c][i]+=pj[c][i];}
            }
            emissions.insert(emissions.end(),rows.begin(),rows.end());
        }
    }
    ofstream bins(folder+"/counts.bin",ios::binary);
    bins.write(reinterpret_cast<const char*>(counts.data()),counts.size()*sizeof(uint64_t));
    bins.write(reinterpret_cast<const char*>(routes.data()),routes.size()*sizeof(uint64_t));
    for(const auto &h:{projected,pending}) for(const auto &row:h)
        bins.write(reinterpret_cast<const char*>(row.data()),row.size()*sizeof(uint64_t));
    ofstream out(folder+"/rows.txt");
    for(auto [c,w,d,k,v,e,l,j,mask]:emissions) out<<c<<' '<<w<<' '<<d<<' '<<k<<' '<<v<<' '<<e<<' '<<l<<' '<<j<<' '<<mask<<'\n';
    require(bool(out)&&bool(bins),"sweep output");
}
} // namespace kd5

extern "C" int kd5_run(int argc,const char **argv) {
    using namespace kd5;
    try {
        require(argc==6 || argc==8,"wordsKA wordsAZ workers probes-in probes-out [fixture folder]");
        omp_set_num_threads(stoi(argv[3]));
        Index idx{index_words(argv[1]),index_words(argv[2])};
        Routes maps;
        for(int w=2;w<=7;w++) for(int d=0;d<2;d++) maps[w][d]=stages(w,d);
        auto specs=systems();
        probes(maps,specs,idx,argv[4],argv[5]);
        if(argc==8) sweep(maps,specs,idx,argv[6],argv[7]);
        return 0;
    } catch(const exception &e) {cerr<<e.what()<<'\n';return 1;}
}
